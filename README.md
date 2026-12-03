# cert-mitmproxy

Add-ons for [mitmproxy](https://github.com/mitmproxy/mitmproxy) to block factoring-based certs (RSA)[^1], discrete-log (ECDSA, DSA, EdDSA, DH/ECDHE), factoring + discrete-log, or lattice-based crypto (ML-KEM, ML-DSA), as a test to see how much of the web depends on different public key signature or encryption algorithms

Website blocks security posture is based on not trusting signing chains or certificates using "compromised" algorithm types (under various encryption algorithm type compromise scenarios), but allowing the cert if it is not "compromised" and an alternative (non-"compromised" algo) signing chain path exists (e.g. "safe" root cert etc).

Upon site blockage, a 502 error is returned, and the blockage reason is displayed in the browser.

## Usage

Install [mitmproxy](https://github.com/mitmproxy/mitmproxy). Run `sh keygen.sh` to generate keys, and then `runproxy.sh` to run the proxy (paths are UNIX-based, modify for other platforms). On macOS it may be necessary to add mitmproxy as a network extension in settings.

[^1]: https://news.ycombinator.com/item?id=50643065
