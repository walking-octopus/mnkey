# mnkey

Backup elliptic private PGP keys as mnemonic phrases.

...

## Why not mnemonikey?

...

## Installation

Install directly from git to your system:

```bash
uv tool install git+https://github.com/walking-octopus/mnkey.git
```

Or with pip/pipx:

```bash
pipx install git+https://github.com/walking-octopus/mnkey.git
```

After installation, the `mnkey` command will be available in your PATH.

## Usage

Export a private key to a mnemonic phrase:
```bash
$ mnkey up [--key path/to/private.key, or read from stdin]
```

Restore a private key from a mnemonic phrase:
```bash
$ mnkey down [--pubkey path/to/public.key, or read from stdin]
```

## TODO

- [ ] Switch to wordlist4096, encode with 24 words <256-bit scalar><32-bit timestamp since 2007-11-01>
- [ ] Public key discovery from keyservers
- [ ] Automatic keyserver upload
