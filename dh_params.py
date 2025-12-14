import secrets


class DHParams:
    def __init__(self, bits=2048):
        self.bits = bits
        # from RFC_3526
        self.p = int(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"
    "29024E088A67CC74020BBEA63B139B22514A08798E3404DD"
    "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"
    "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D"
    "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"
    "83655D23DCA3AD961C62F356208552BB9ED529077096966D"
    "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9"
    "DE2BCBF6955817183995497CEA956AE515D2261898FA0510"
    "15728E5A8AACAA68FFFFFFFFFFFFFFFF", 16
)
        self.g = 2
        self.q = self.p // 2

    @staticmethod
    def int_to_hex(value):
        return hex(value)[2:].upper()

    @staticmethod
    def hex_to_int(hex_str):
        return int(hex_str, 16)

    def is_valid_public_key(self, public_key):
        if self.p is None:
            return False

        # [2, p-1]?
        if not (2 < public_key < self.p - 1):
            return False

        if public_key % self.p == 1:
            return False

        # Right order?
        return pow(public_key, self.q, self.p) == 1

    def generate_private_key(self):
        return secrets.randbelow(self.q - 2) + 2    # xa = [2, q-2]

    def compute_public_key(self, private_key):
        return pow(self.g, private_key, self.p) # ya = g^xa mod p

    def compute_shared_secret(self, private_key, other_public_key):
        # ZZ = yb^xa mod p = ya^xb mod p = g^(xa*xb) mod p
        return pow(other_public_key, private_key, self.p)
