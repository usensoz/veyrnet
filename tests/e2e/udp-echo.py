import socket
import sys


def main():
    mode, address = sys.argv[1:3]
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        if mode == "server":
            sock.bind((address, 9090))
            while True:
                data, client = sock.recvfrom(1400)
                sock.sendto(data, client)
        else:
            sock.settimeout(0.5)
            sock.connect((address, 9090))
            for i in range(8):
                payload = f"veyrnet-udp-{i}".encode()
                sock.send(payload)
                try:
                    if sock.recv(1400) == payload:
                        return
                except TimeoutError:
                    continue
            raise SystemExit("no matching UDP echo over the mesh")


if __name__ == "__main__":
    main()
