import socket
import json
import struct
import sys
from dh_params import DHParams


def send_json(socket, data):
    json_data = json.dumps(data, indent=2).encode()
    length = len(json_data)
    socket.send(struct.pack('!I', length))
    socket.send(json_data)
    print("\nSent:")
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


class DHClient:
    def __init__(self, host='127.0.0.1', port=12345, test_mode=False):
        self.host = host
        self.port = port
        self.dh = DHParams()
        self.socket = None
        self.shared_secret = None
        self.test_mode = test_mode

    def connect(self):
        self.socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.socket.connect((self.host, self.port))

        print(f"Connected to {self.host}:{self.port}")

        try:
            params_msg = receive_json(self.socket)
            if not params_msg:
                raise ConnectionError("No params from server")

            print("Received:")
            print(json.dumps(params_msg, indent=2))
            print()

            if params_msg.get("type") != "parameters":
                raise ValueError("Parameters were expected")

            server_public_key = self.dh.hex_to_int(params_msg["pub_key"])

            self.dh.p = self.dh.hex_to_int(params_msg["p"])
            self.dh.g = self.dh.hex_to_int(params_msg["g"])
            self.dh.q = self.dh.hex_to_int(params_msg["q"])

            client_private_key = self.dh.generate_private_key()
            client_public_key = self.dh.compute_public_key(client_private_key)
            print(f"Generated secret key: {self.dh.int_to_hex(client_private_key)}")
            print(f"Generated public key: {self.dh.int_to_hex(client_public_key)}")

            if self.test_mode:
                client_public_key = self.dh.p + 10

            client_key_msg = {
                "type": "client_public_key",
                "pub_key": self.dh.int_to_hex(client_public_key)
            }
            send_json(self.socket, client_key_msg)

            response = receive_json(self.socket)
            if response.get("type") == "ERROR":
                print(f"ERROR: {response.get('message')}")
                return
            elif response.get("type") == "success":
                print("Received:")
                print(json.dumps(response, indent=2))
                self.shared_secret = self.dh.compute_shared_secret(
                    client_private_key,
                    server_public_key
                )

                server_secret = self.dh.hex_to_int(response.get("sh_secret", 0))

                print(f"\nLocal ZZ: {self.dh.int_to_hex(self.shared_secret)}")
                print(f"Server ZZ: {self.dh.int_to_hex(server_secret)}")

                if server_secret == self.shared_secret:
                    print(f"\nSuccess. Key exchange done")
                else:
                    print(f"\nFailure! ZZ aren't equal!")

        except Exception as e:
            print(f"Error: {e}")
            raise

    def disconnect(self):
        if self.socket:
            self.socket.close()

    def get_shared_secret(self):
        return self.shared_secret


if __name__ == "__main__":
    test_mode = False
    if len(sys.argv) > 1:
        if sys.argv[1] == "-1":
            test_mode = True

    client = DHClient(test_mode=test_mode)
    try:
        client.connect()
    except Exception as e:
        print(f"Fault: {e}")
    finally:
        client.disconnect()