require 'rails_helper'

RSpec.describe PassportChip::ActiveAuthentication do
  include PassportChipHelper

  let(:nonce) { 'issued-nonce' }
  let(:challenge) { described_class.challenge(nonce) }
  let(:chip_key) { OpenSSL::PKey::EC.generate('prime256v1') }
  let(:digest) { 'SHA256' }
  let(:signature) { passport_plain_ecdsa(chip_key, challenge, digest) }
  let(:data_groups) { { 15 => passport_data_group_15(chip_key) } }

  subject(:check) { described_class.new(data_groups:, nonce:, signature:) }

  it 'derives eight bytes from the nonce' do
    prefix = 'login-passport-chip-active-authentication-v1:'
    expected = OpenSSL::Digest.digest('SHA256', "#{prefix}issued-nonce")[0, 8]

    expect(challenge).to eq(expected)
    expect(described_class.challenge('another')).not_to eq(challenge)
  end

  it 'is not required of a chip without data group 15' do
    expect(described_class.new(data_groups: {}, nonce:, signature: nil).required?).to eq(false)
    expect(check.required?).to eq(true)
  end

  context 'with an elliptic curve key' do
    it 'accepts a plain signature over the challenge' do
      expect(check.valid?).to eq(true)
    end

    it 'refuses a signature over the challenge for another nonce' do
      other = described_class.new(data_groups:, nonce: 'another', signature:)

      expect(other.valid?).to eq(false)
    end

    it 'refuses a signature by another key' do
      forged = passport_plain_ecdsa(OpenSSL::PKey::EC.generate('prime256v1'), challenge, digest)

      expect(described_class.new(data_groups:, nonce:, signature: forged).valid?).to eq(false)
    end

    it 'refuses a missing or malformed signature' do
      expect(described_class.new(data_groups:, nonce:, signature: nil).valid?).to eq(false)
      expect(described_class.new(data_groups:, nonce:, signature: 'abc').valid?).to eq(false)
    end

    context 'on a larger curve with no hash named' do
      let(:chip_key) { OpenSSL::PKey::EC.generate('secp384r1') }
      let(:digest) { 'SHA384' }

      it 'tries the hash that fits the curve' do
        expect(check.valid?).to eq(true)
      end
    end

    context 'when data group 14 names the hash' do
      let(:data_groups) do
        super().merge(14 => passport_data_group_14('0.4.0.127.0.7.1.1.4.1.3'))
      end

      it 'accepts a signature made with it' do
        expect(check.valid?).to eq(true)
      end

      context 'and the signature was made with another' do
        let(:digest) { 'SHA1' }

        it 'is refused' do
          expect(check.valid?).to eq(false)
        end
      end
    end
  end

  context 'with an RSA key' do
    let(:chip_key) { OpenSSL::PKey::RSA.new(2048) }
    let(:trailer) { :sha256 }
    let(:signature) { passport_iso9796_signature(chip_key, challenge, trailer:) }

    it 'accepts a signature with message recovery and a two byte trailer' do
      expect(check.valid?).to eq(true)
    end

    context 'with the one byte trailer for SHA-1' do
      let(:trailer) { :sha1 }

      it 'is accepted' do
        expect(check.valid?).to eq(true)
      end
    end

    it 'accepts the modulus less the result, which the standard allows the chip to send' do
      mirrored = (chip_key.n - OpenSSL::BN.new(signature, 2)).to_s(2)

      expect(described_class.new(data_groups:, nonce:, signature: mirrored).valid?).to eq(true)
    end

    it 'refuses a signature over the challenge for another nonce' do
      expect(described_class.new(data_groups:, nonce: 'another', signature:).valid?).to eq(false)
    end

    it 'refuses a signature by another key' do
      forged = passport_iso9796_signature(OpenSSL::PKey::RSA.new(2048), challenge, trailer:)

      expect(described_class.new(data_groups:, nonce:, signature: forged).valid?).to eq(false)
    end
  end
end
