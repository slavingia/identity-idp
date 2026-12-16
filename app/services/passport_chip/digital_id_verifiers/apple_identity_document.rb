# frozen_string_literal: true

module PassportChip
  module DigitalIdVerifiers
    # The encrypted data of a PKIdentityDocument from Verify with Wallet.
    class AppleIdentityDocument < Base
      MISSING = [
        'HPKE decryption (DHKEM P-256, HKDF-SHA256, AES-GCM) with the private key of the ' \
          'merchant identifier certificate; Ruby\'s OpenSSL does not bind HPKE',
        'the session transcript built from the nonce, the merchant identifier and the team ' \
          'identifier',
        'ISO 18013-5 checks of the mdoc inside: issuer signature and chain, element digests, ' \
          'device signature, validity',
        'the issuer certificates to trust for each document type',
      ].freeze
    end
  end
end
