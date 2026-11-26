# certmitmproxy

addons for mitmproxy to block RSA-based certs[^1], or RSA + ECDSA, as a test to see how much of the web depends on different public key signature or encryption algorithms

## Usage

Install mitmproxy. Run `sh keygen.sh` to generate keys, and then `runproxy.sh` to run the proxy (paths are UNIX-based, modify for other platforms). On macOS it may be necessary to add mitmproxy as a network extension in settings.

[^1]: https://news.ycombinator.com/item?id=50643065
