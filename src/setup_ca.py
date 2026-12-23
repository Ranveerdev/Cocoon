import argparse
import datetime
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID


def main():
    parser = argparse.ArgumentParser(description="Generate local Root CA for Cocoon")
    parser.add_argument("--cert", required=True, help="Output path for CA certificate (.crt)")
    parser.add_argument("--key", required=True, help="Output path for CA private key (.key)")
    args = parser.parse_args()

    # 1. Generate a 2048-bit RSA key for the local CA.
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    # 2. Build the CA certificate subject/issuer (self-signed).
    ca_name = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, "Cocoon Local Verifier CA"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Cocoon P2P Verifier"),
    ])

    now = datetime.datetime.now(datetime.timezone.utc)

    # 3. Build the certificate. It is a CA (BasicConstraints ca=True).
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=3650))
        .add_extension(
            x509.BasicConstraints(ca=True, path_length=0),
            critical=True,
        )
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .sign(ca_key, hashes.SHA256())
    )

    # 4. Write the private key (PEM, unencrypted for local proxy use).
    with open(args.key, "wb") as f:
        f.write(ca_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        ))

    # 5. Write the certificate (PEM).
    with open(args.cert, "wb") as f:
        f.write(ca_cert.public_bytes(serialization.Encoding.PEM))

    print(f"[+] CA certificate written to: {args.cert}")
    print(f"[+] CA private key written to: {args.key}")
    print("[!] Now install the .crt file into your OS/browser trust store.")


if __name__ == "__main__":
    main()
