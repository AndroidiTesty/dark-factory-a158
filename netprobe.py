"""Vrati 0 = sit zavrena (spojeni selhalo), 1 = sit otevrena. Bez curl a wget, jen stdlib."""
import socket, sys
try:
    socket.create_connection(("1.1.1.1", 443), timeout=3).close()
    print("OPEN"); sys.exit(1)
except OSError:
    print("CLOSED"); sys.exit(0)
