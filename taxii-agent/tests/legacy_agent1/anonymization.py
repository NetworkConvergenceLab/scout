import uuid
from hashlib import sha256

def anonymize_value(value, method="mask"):
    if method == "mask":
        return "*****"  # Simple masking
    elif method == "hash":
        #return "#####"
        if isinstance(value, str):
            return sha256(value.encode()).hexdigest()  # Hashing for strings
        else:
            return sha256(str(value).encode()).hexdigest()  # Hashing for other types
    elif method == "tokenize":
        return f"TOKEN_{uuid.uuid4()}"  # Tokenization
    else:
        return "ANONYMIZED"