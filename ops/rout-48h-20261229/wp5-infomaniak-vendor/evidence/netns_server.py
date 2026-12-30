import socket
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(('127.0.0.1', 18099)); s.listen(1)
print('bound', flush=True)
c, _ = s.accept()
c.sendall(b'HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\nok')
c.close()
