import base64
import json

_BYTES_SUFFIX = '_b64'


def bytes_to_b64(data):
    assert isinstance(data, bytes), "Input must be bytes"
    return base64.b64encode(data).decode('utf-8')

def b64_to_bytes(data):
    assert isinstance(data, str), "Input must be string"
    return base64.b64decode(data.encode('utf-8'), validate=True)


def serialize_command(command_dc):
    """Encode byte fields as Base64 and sort keys for signatures."""
    def encode_fields(value):
        if isinstance(value, dict):
            encoded = {}
            for key, item in value.items():
                if key.endswith(_BYTES_SUFFIX):
                    raise ValueError("Keys ending in _b64 are reserved")

                if isinstance(item, bytes):
                    encoded[f"{key}{_BYTES_SUFFIX}"] = bytes_to_b64(item)
                else:
                    encoded[key] = encode_fields(item)
            return encoded

        if isinstance(value, list):
            return [encode_fields(item) for item in value]

        if isinstance(value, bytes):
            raise TypeError("Bytes must be stored under a dictionary key")

        return value

    return json.dumps(encode_fields(command_dc), sort_keys=True, allow_nan=False)


def deserialize_command(text):
    """Decode byte fields and reject duplicate keys."""
    def decode_fields(pairs):
        fields = {}
        for key, value in pairs:
            if key.endswith(_BYTES_SUFFIX):
                key = key[:-len(_BYTES_SUFFIX)]
                if not isinstance(value, str):
                    raise ValueError("Base64 field must contain a string")
                value = b64_to_bytes(value)

            if key in fields:
                raise ValueError("Duplicate or conflicting field")
            fields[key] = value
        return fields
        
    command = json.loads(text, object_pairs_hook=decode_fields)
    if not isinstance(command, dict):
        raise ValueError("Command must be a dictionary")

    return command
