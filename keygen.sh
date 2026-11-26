mkdir -p ~/.mitmproxy-ecdsa
openssl req -x509 -newkey ec \
  -pkeyopt ec_paramgen_curve:prime256v1 \
  -keyout ~/.mitmproxy-ecdsa/ca.key \
  -out ~/.mitmproxy-ecdsa/ca.crt \
  -days 3650 -nodes \
  -subj "/CN=mitmproxy-ecdsa-ca" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign"

cat ~/.mitmproxy-ecdsa/ca.key ~/.mitmproxy-ecdsa/ca.crt > ~/.mitmproxy-ecdsa/mitmproxy-ca.pem

# mitmproxy --set confdir=~/.mitmproxy-ecdsa

cp ~/.mitmproxy-ecdsa/ca.crt ~/.mitmproxy-ecdsa/mitmproxy-ca-cert.pem
