import secrets


class Objects:
    @staticmethod
    def new_id():
        """Generate a 32-character hexadecimal object ID."""
        return secrets.token_hex(16)

    @staticmethod
    def is_valid_id(object_id):
        if not isinstance(object_id, str) or len(object_id) != 32:
            return False
        return all(character in "0123456789abcdef" for character in object_id)
