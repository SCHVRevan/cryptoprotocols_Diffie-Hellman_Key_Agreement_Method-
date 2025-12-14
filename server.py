import socket
import threading
import json
import struct
from dh_params import DHParams


def send_json(socket, data):
    json_data = json.dumps(data, indent=2).encode()
    length = len(json_data)
    socket.send(struct.pack('!I', length))
    socket.send(json_data)
    print("Sent:")
    print(json.dumps(data, indent=2))
    print()


def receive_json(socket):
    length_data = socket.recv(4)
    if not length_data:
        return None
    length = struct.unpack('!I', length_data)[0]
    data = b''
    while len(data) < length:
        chunk = socket.recv(length - len(data))
        if not chunk:
            return None
        data += chunk
    return json.loads(data.decode())


class DHServer:
    def __init__(self, host='0.0.0.0', port=12345):
        self.host = host
        self.port = port
        self.dh = DHParams()
        self.server_socket = None
        self.server_private_key = None
        self.server_public_key = None

    def start(self):
        self.server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.server_socket.bind((self.host, self.port))
        self.server_socket.listen(5)

        print(f"Server started {self.host}:{self.port}")
        print(f"Using parameters from RFC 3526 (2048-bit MODP Group)")
        print(f"p = {self.dh.int_to_hex(self.dh.p)}")
        print(f"g = {self.dh.int_to_hex(self.dh.g)}")
        print(f"q = {self.dh.int_to_hex(self.dh.q)}")

        self.server_private_key = self.dh.generate_private_key()
        self.server_public_key = self.dh.compute_public_key(self.server_private_key)
        print(f"Generated secret key: {self.dh.int_to_hex(self.server_private_key)}")
        print(f"Generated public key: {self.dh.int_to_hex(self.server_public_key)}")

        while True:
            client_socket, addr = self.server_socket.accept()
            print(f"\nNew connection from {addr}")
            thread = threading.Thread(target=self.handle_client, args=(client_socket, addr))
            thread.start()

    def handle_client(self, client_socket, addr):
        try:
            params_msg = {
                "type": "parameters",
                "p": self.dh.int_to_hex(self.dh.p),
                "g": self.dh.int_to_hex(self.dh.g),
                "q": self.dh.int_to_hex(self.dh.q),
                "pub_key": self.dh.int_to_hex(self.server_public_key)
            }
            send_json(client_socket, params_msg)

            client_msg = receive_json(client_socket)

            print(f"Received:")
            print(json.dumps(client_msg, indent=2))

            if client_msg.get("type") != "client_public_key":
                error_msg = {"type": "ERROR", "message": "Client public key was expected"}
                send_json(client_socket, error_msg)
                return

            client_public_key = self.dh.hex_to_int(client_msg["pub_key"])

            if not self.dh.is_valid_public_key(client_public_key):
                error_msg = {
                    "type": "ERROR",
                    "message": "Invalid public key!"
                }
                send_json(client_socket, error_msg)
                print(f"Rejected invalid key from {addr}")
                return

            shared_secret = self.dh.compute_shared_secret(
                self.server_private_key,
                client_public_key
            )

            print(f"\n> ZZ: {self.dh.int_to_hex(shared_secret)}")

            success_msg = {
                "type": "success",
                "message": "Key exchange done",
                "sh_secret": self.dh.int_to_hex(shared_secret)
            }
            send_json(client_socket, success_msg)

            print(f"Key exchange done")

        except Exception as e:
            print(f"[Error with {addr}]: {e}")
        finally:
            client_socket.close()


if __name__ == "__main__":
    server = DHServer()
    try:
        server.start()
    except KeyboardInterrupt:
        print("Server stopped")
