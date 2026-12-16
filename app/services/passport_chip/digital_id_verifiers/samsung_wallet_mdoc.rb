# frozen_string_literal: true

module PassportChip
  module DigitalIdVerifiers
    # Verify with Samsung Wallet, which is a partner flow of its own: the
    # wallet calls the relying party's server with its key and then with the
    # authentication data, each as a signed and encrypted JWT, around an
    # ISO 18013-5 session opened with device engagement bytes.
    class SamsungWalletMdoc < Base
      MISSING = [
        'the two server endpoints the wallet calls (key, then authentication data) and the ' \
          'session shared between them',
        'decryption and signature checks of those JWTs with the partner keys',
        'building the mdoc request from the device engagement bytes and decrypting the ' \
          'response with the ISO 18013-5 session keys',
        'ISO 18013-5 checks of the mdoc: issuer signature and chain, element digests, device ' \
          'signature, validity',
        'the issuer certificates to trust for each document type',
      ].freeze
    end
  end
end
