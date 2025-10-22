import argparse
import sys

def main():
    parser = argparse.ArgumentParser(description='PGP key mnemonic backup tool')
    subparsers = parser.add_subparsers(dest='command', required=True)
    
    up_parser = subparsers.add_parser('up', help='Export mnemonic from private key')
    up_parser.add_argument('--key', type=str, help='Path to private key file (default: stdin)')
    
    down_parser = subparsers.add_parser('down', help='Restore private key from mnemonic')
    down_parser.add_argument('--pubkey', type=str, help='Path to public key file (default: stdin)')
    
    args = parser.parse_args()
    
    if args.command == 'up':
        from src.up import export_key
        key_source = open(args.key, 'r') if args.key else sys.stdin
        export_key(key_source)
    elif args.command == 'down':
        from src.down import restore_key
        pubkey_source = open(args.pubkey, 'r') if args.pubkey else sys.stdin
        restore_key(pubkey_source)

if __name__ == "__main__":
    main()