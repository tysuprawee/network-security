import secrets

MAX_VERSION = (1 << 63) - 1

class Objects:
    @staticmethod
    def new_id():
        return secrets.token_hex(16)

    @staticmethod
    def is_valid_id(object_id):
        if not isinstance(object_id, str) or len(object_id) != 32:
            return False
        return all(ch in '0123456789abcdef' for ch in object_id)

def valid_version(version):
    return type(version) is int and 0 < version <= MAX_VERSION
