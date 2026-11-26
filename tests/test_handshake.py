import logging
import socket
import struct
import unittest
from binascii import crc32
from types import SimpleNamespace
from unittest.mock import Mock

from fastcopy.client import Client
from fastcopy.network import Flag, Packet, PacketError, recv_pkt, send_pkt
from fastcopy.server import WatchDog


class HandshakeSocket:
    def __init__(self, connection):
        self.connection = connection

    def getpeername(self):
        return '127.0.0.1', 12345

    def settimeout(self, timeout):
        self.connection.settimeout(min(timeout, 0.1))

    def __getattr__(self, name):
        return getattr(self.connection, name)


class HandshakeTests(unittest.TestCase):
    def socketpair(self):
        local, remote = socket.socketpair()
        self.addCleanup(local.close)
        self.addCleanup(remote.close)
        remote.settimeout(1)
        return local, remote

    def client(self):
        client = Client.__new__(Client)
        client.action = Flag.PULL
        return client

    def test_sid_precedes_transfer_packets(self):
        local, remote = self.socketpair()
        session_id = b'0123456789abcdef'
        porter = SimpleNamespace(
            sid=session_id,
            conn_pool=Mock(),
            start=lambda: send_pkt(local, Packet.load(Flag.MONOFILE, True)),
        )
        server = SimpleNamespace(create_porter=lambda *args: porter)
        watchdog = WatchDog(server, HandshakeSocket(local))
        watchdog.start()
        try:
            self.assertEqual(self.client().handshake(remote, '{}'), session_id)
            self.assertEqual(recv_pkt(remote).flag, Flag.MONOFILE)
        finally:
            watchdog.join(1)
        self.assertFalse(watchdog.is_alive())

    def test_client_rejects_non_sid_response(self):
        local, remote = self.socketpair()
        send_pkt(local, Packet.load(Flag.MONOFILE, True))
        with self.assertRaises(PacketError):
            self.client().handshake(remote, '{}')

    def test_client_rejects_short_sid(self):
        local, remote = self.socketpair()
        send_pkt(local, Packet(Flag.SID, b'invalid'))
        with self.assertRaises(PacketError):
            self.client().handshake(remote, '{}')

    def test_client_rejects_legacy_sid_header(self):
        local, remote = self.socketpair()
        session_id = b'0123456789abcdef'
        local.sendall(struct.pack('>BIH', Flag.SID, crc32(session_id), len(session_id)) + session_id)
        with self.assertRaises(PacketError):
            self.client().handshake(remote, '{}')

    def test_server_rejects_legacy_request_without_timeout(self):
        local, remote = self.socketpair()
        body = b'{"user":"test","srcs":["/tmp/file"],"include":"*","exclude":[]}'
        remote.sendall(struct.pack('>BIH', Flag.PULL, crc32(body), len(body)) + body)
        server = Mock()
        watchdog = WatchDog(server, HandshakeSocket(local))
        with self.assertLogs(level=logging.ERROR) as messages:
            watchdog.run()
        self.assertNotIn('handshake timeout', '\n'.join(messages.output))
        self.assertIn('protocol', '\n'.join(messages.output))
        self.assertEqual(remote.recv(1), b'')
        server.create_porter.assert_not_called()

    def test_size_limit_is_checked_before_reading_body(self):
        local, remote = self.socketpair()
        remote.settimeout(0.1)
        local.sendall(struct.pack('>BII', Flag.SID, 0, 1000000))
        with self.assertRaises(PacketError):
            recv_pkt(remote, max_length=16)

    def test_valid_attach_joins_existing_pool(self):
        local, remote = self.socketpair()
        session_id = b'0123456789abcdef'
        pool = Mock()
        server = SimpleNamespace(porters={session_id: SimpleNamespace(conn_pool=pool)})
        send_pkt(remote, Packet.load(Flag.ATTACH, session_id))
        connection = HandshakeSocket(local)
        WatchDog(server, connection).run()
        pool.add.assert_called_once_with(connection)


if __name__ == '__main__':
    unittest.main()
