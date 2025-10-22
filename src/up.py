import pgpy
from mnemonic import Mnemonic
from random import randint
import sys

def mnemonize(key):
    s = key._key.keymaterial.s
    s_bytes = s.to_bytes(32, byteorder='big')
    
    m = Mnemonic()
    phrase = m.to_mnemonic(s_bytes)
    return phrase.split(" ")

def verify_phrase(phrase):
    print("Your key phrase is\n")
    print('\n'.join(' '.join(f'{w:12s}' for w in phrase[i*6:(i+1)*6]) for i in range(4)))
    
    print("\nCopy it to a securely-stored paper. Recite two random words to confirm.")
    input("\nPress ENTER to proceed...")
    print("\033c\033[3J", end='')
    
    for _ in range(2):
        n = randint(0, len(phrase)-1)
        print(f"What is the word #{n+1}?")
        
        ans = input("> ")
        if ans != phrase[n]:
            return False
    
    return True

def export_key(key_source):
    """Export mnemonic from private key"""
    key_data = key_source.read()
    key, _ = pgpy.PGPKey.from_blob(key_data)
    
    if key.is_protected:
        print("ERROR: Private key is password-protected!", file=sys.stderr)
        sys.exit(1)

    if key.is_public:
        print("ERROR: This is a public key, not a private key.", file=sys.stderr)
        sys.exit(1)

    phrase = mnemonize(key)
    while not verify_phrase(phrase):
        print("Please try again.\n")
    
    print("\nMnemonic verified.")

    if key.is_primary():
        print("Remember: Subkeys are not backed up and must be regenerated after restore or mnemonized separately.")
    else:
        print("Remember: Make sure you've backed up your primary Authorization key as it is the root of your identity.")
    
    print("\nPublish your public key to multiple keyservers, public websites, or your associates for recovery:\n")
    print(key.pubkey)
