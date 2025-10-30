from os import getenv

from dotenv import load_dotenv

load_dotenv()

key_128: int = int(getenv("KEY_128", "0x0"), 16)
plaintext: str = getenv("PLAINTEXT")
