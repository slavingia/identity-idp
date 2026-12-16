# frozen_string_literal: true

module DigitalId
  # Hybrid public key encryption as RFC 9180 defines it, in base mode, for the
  # one suite the wallet protocols use: DHKEM(P-256, HKDF-SHA256), HKDF-SHA256
  # and AES-128-GCM. Ruby's OpenSSL does not bind HPKE, so it is assembled here
  # from ECDH, HMAC and AES-GCM. Only the first message of a context is
  # handled, which is all a single response needs.
  module Hpke
    KEM_ID = 0x0010
    KDF_ID = 0x0001
    AEAD_ID = 0x0001
    KEM_SUITE = ('KEM'.b + [KEM_ID].pack('n')).freeze
    HPKE_SUITE = ('HPKE'.b + [KEM_ID, KDF_ID, AEAD_ID].pack('nnn')).freeze
    CURVE = 'prime256v1'
    HASH_LENGTH = 32
    KEY_LENGTH = 16
    NONCE_LENGTH = 12
    TAG_LENGTH = 16
    POINT_LENGTH = 65

    module_function

    # @param [OpenSSL::PKey::EC] recipient_key The recipient's private key
    # @param [String] enc The sender's ephemeral public key, uncompressed
    # @return [String] The plaintext
    def open(recipient_key:, enc:, info:, ciphertext:, aad: '')
      raise Error.new(:decryption) if enc.bytesize != POINT_LENGTH
      shared_secret = decap(enc.b, recipient_key)
      key, nonce = key_schedule(shared_secret, info.b)
      raise Error.new(:decryption) if ciphertext.bytesize < TAG_LENGTH

      cipher = OpenSSL::Cipher.new('aes-128-gcm').decrypt
      cipher.key = key
      cipher.iv = nonce
      cipher.auth_tag = ciphertext.b.byteslice(-TAG_LENGTH, TAG_LENGTH)
      cipher.auth_data = aad.b
      cipher.update(ciphertext.b.byteslice(0, ciphertext.bytesize - TAG_LENGTH)) + cipher.final
    rescue OpenSSL::OpenSSLError
      raise Error.new(:decryption)
    end

    # @param [OpenSSL::PKey::EC] recipient_public_key
    # @param [OpenSSL::PKey::EC] ephemeral_key Given only to reproduce known answers
    # @return [Array(String, String)] enc and the ciphertext with its tag
    def seal(recipient_public_key:, info:, plaintext:, aad: '', ephemeral_key: nil)
      ephemeral_key ||= OpenSSL::PKey::EC.generate(CURVE)
      enc = serialize(ephemeral_key)
      dh = ephemeral_key.dh_compute_key(recipient_public_key.public_key)
      shared_secret = extract_and_expand(dh, enc + serialize(recipient_public_key))
      key, nonce = key_schedule(shared_secret, info.b)

      cipher = OpenSSL::Cipher.new('aes-128-gcm').encrypt
      cipher.key = key
      cipher.iv = nonce
      cipher.auth_data = aad.b
      ciphertext = cipher.update(plaintext.b) + cipher.final
      [enc, ciphertext + cipher.auth_tag]
    end

    def serialize(key)
      key.public_key.to_octet_string(:uncompressed)
    end

    def decap(enc, recipient_key)
      group = OpenSSL::PKey::EC::Group.new(CURVE)
      point = OpenSSL::PKey::EC::Point.new(group, OpenSSL::BN.new(enc, 2))
      raise Error.new(:decryption) if !point.on_curve? || point.infinity?
      dh = recipient_key.dh_compute_key(point)
      extract_and_expand(dh, enc + serialize(recipient_key))
    end

    def extract_and_expand(dh, kem_context)
      eae_prk = labeled_extract(KEM_SUITE, '', 'eae_prk', dh)
      labeled_expand(KEM_SUITE, eae_prk, 'shared_secret', kem_context, HASH_LENGTH)
    end

    def key_schedule(shared_secret, info)
      psk_id_hash = labeled_extract(HPKE_SUITE, '', 'psk_id_hash', '')
      info_hash = labeled_extract(HPKE_SUITE, '', 'info_hash', info)
      context = "\x00".b + psk_id_hash + info_hash
      secret = labeled_extract(HPKE_SUITE, shared_secret, 'secret', '')
      [
        labeled_expand(HPKE_SUITE, secret, 'key', context, KEY_LENGTH),
        labeled_expand(HPKE_SUITE, secret, 'base_nonce', context, NONCE_LENGTH),
      ]
    end

    def labeled_extract(suite, salt, label, ikm)
      salt = "\x00".b * HASH_LENGTH if salt.empty?
      OpenSSL::HMAC.digest('SHA256', salt, 'HPKE-v1'.b + suite + label.b + ikm.b)
    end

    def labeled_expand(suite, prk, label, info, length)
      labeled_info = [length].pack('n') + 'HPKE-v1'.b + suite + label.b + info.b
      output = ''.b
      block = ''.b
      counter = 0
      while output.bytesize < length
        counter += 1
        block = OpenSSL::HMAC.digest('SHA256', prk, block + labeled_info + [counter].pack('C'))
        output << block
      end
      output.byteslice(0, length)
    end
  end
end
