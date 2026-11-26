import os
import socket
import tempfile
import time
import unittest
from collections import Counter
from getpass import getuser
from pathlib import Path
from unittest.mock import Mock

from fastcopy.config import ACK_RTO_FACTOR, ACK_STALL_TIMEOUT, ACK_TIMEOUT, CHUNK_SIZE, CONN_WINDOW, LEN_HEAD
from fastcopy.network import ConnectionPool, Flag, Packet
from fastcopy.transfer import FileInfo, Sender


class SenderWindowTests(unittest.TestCase):
    n_conns = 4

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        path = Path(directory.name) / 'payload.bin'
        path.write_bytes(os.urandom(CHUNK_SIZE * self.n_conns * CONN_WINDOW * 2))
        self.sender = Sender(b'\0' * 16, getuser(), [str(path)], 128)
        self.sender.tree[0] = FileInfo.load(0, path, Path(path.name))
        self.conns = [Mock(name=f'conn{index}') for index in range(self.n_conns)]
        self.sender.conn_pool = Mock(connections=set(self.conns))
        self.sender.conn_pool.send_on.return_value = True

    def sent_per_conn(self) -> Counter:
        return Counter(call.args[0] for call in self.sender.conn_pool.send_on.call_args_list)

    def test_fills_every_connection_up_to_its_window(self):
        self.sender._activate_file(0)

        self.assertEqual(sorted(self.sent_per_conn().values()), [CONN_WINDOW] * self.n_conns)

    def test_stalled_connection_does_not_block_the_others(self):
        self.sender._activate_file(0)
        stalled = self.conns[0]
        for seq, (conn, _sent_at, _packet) in list(self.sender.inflight[0].items()):
            if conn is not stalled:
                self.sender._on_chunk_ack(0, seq)

        sent = self.sent_per_conn()
        self.assertEqual(sent[stalled], CONN_WINDOW)
        for conn in self.conns[1:]:
            self.assertEqual(sent[conn], 2 * CONN_WINDOW)

    def test_stale_chunks_are_retransmitted_on_other_connections(self):
        self.sender._activate_file(0)
        stalled = self.conns[0]
        inflight = self.sender.inflight[0]
        for seq, (conn, _sent_at, packet) in list(inflight.items()):
            if conn is stalled:
                inflight[seq] = (conn, 0.0, packet)
        self.sender.conn_pool.send_on.reset_mock()

        self.sender._retransmit_stale()

        targets = self.sent_per_conn()
        self.assertEqual(sum(targets.values()), CONN_WINDOW)
        self.assertNotIn(stalled, targets)

    def test_avoids_connection_without_recent_ack_progress(self):
        stalled, active = self.conns[:2]
        self.sender.conn_pool.connections = {stalled, active}
        now = time.time()
        self.sender.conn_unacked = {stalled: 1, active: 2}
        self.sender.conn_last_ack = {
            stalled: now - ACK_STALL_TIMEOUT - 1,
            active: now,
        }

        self.assertIs(self.sender._pick_conn(), active)

    def test_ack_timeout_scales_with_smoothed_connection_rtt(self):
        conn = self.conns[0]
        self.assertEqual(self.sender._ack_timeout(conn), ACK_TIMEOUT)

        self.sender.conn_rtt[conn] = ACK_TIMEOUT

        self.assertEqual(self.sender._ack_timeout(conn), ACK_RTO_FACTOR * ACK_TIMEOUT)


class ConnectionPoolPickTests(unittest.TestCase):
    def test_control_packets_rotate_across_idle_connections(self):
        pool = ConnectionPool(16)
        peers = []
        for _ in range(4):
            local, remote = socket.socketpair()
            self.addCleanup(remote.close)
            pool.add(local)
            peers.append(remote)
        self.addCleanup(pool.stop)

        packet = Packet.load(Flag.FILE_CHUNK_ACK, 0, 0)
        for _ in range(8):
            self.assertTrue(pool.send_or_drop(packet))
            time.sleep(0.01)
        self.assertTrue(pool.drain(3))

        size = LEN_HEAD + packet.length
        counts = []
        for remote in peers:
            remote.setblocking(False)
            try:
                counts.append(len(remote.recv(4096)) // size)
            except BlockingIOError:
                counts.append(0)
        self.assertEqual(sum(counts), 8)
        self.assertTrue(all(counts), counts)


if __name__ == '__main__':
    unittest.main()
