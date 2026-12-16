require 'rails_helper'

RSpec.describe DigitalId::Jose do
  include DigitalIdHelper

  let(:key) { OpenSSL::PKey::EC.generate('prime256v1') }

  describe '.thumbprint' do
    # The example key and thumbprint of OpenID4VP 1.0 appendix B.2.6.2
    it 'matches the example in OpenID4VP' do
      jwk = {
        'kty' => 'EC',
        'crv' => 'P-256',
        'x' => 'DxiH5Q4Yx3UrukE2lWCErq8N8bqC9CHLLrAwLz5BmE0',
        'y' => 'XtLM4-3h5o3HUH0MHVJV0kyq0iBlrBwlh8qEDMZ4-Pc',
        'use' => 'enc',
        'alg' => 'ECDH-ES',
        'kid' => '1',
      }

      expect(described_class.thumbprint(jwk).unpack1('H*')).to eq(
        '4283ec927ae0f208daaa2d026a814f2b22dca52cf85ffa8f3f8626c6bd669047',
      )
    end
  end

  describe '.concat_kdf' do
    # RFC 7518 appendix C
    it 'derives the key of the RFC example' do
      shared = [
        158, 86, 217, 29, 129, 113, 53, 211, 114, 131, 66, 131, 191, 132, 38, 156,
        251, 49, 110, 163, 218, 128, 106, 72, 246, 218, 167, 121, 140, 254, 144, 196
      ].pack('C*')
      header = { 'enc' => 'A128GCM', 'apu' => 'QWxpY2U', 'apv' => 'Qm9i' }

      expect(described_class.encode64(described_class.concat_kdf(shared, header, 16))).to eq(
        'VqqN6vgjbSBcIijNcacQGg',
      )
    end
  end

  describe '.decrypt' do
    it 'reads what was encrypted to the key, with either content encryption' do
      %w[A128GCM A256GCM].each do |enc|
        expect(described_class.decrypt(digital_id_jwe('hello', key, enc:), key)).to eq('hello')
      end
    end

    it 'refuses another key, a changed header and other algorithms' do
      jwe = digital_id_jwe('hello', key)
      header, rest = jwe.split('.', 2)
      other_header = described_class.encode64(
        JSON.generate(JSON.parse(described_class.decode64(header)).merge('kid' => '2')),
      )
      direct = described_class.encode64(JSON.generate('alg' => 'dir', 'enc' => 'A128GCM'))

      expect { described_class.decrypt(jwe, OpenSSL::PKey::EC.generate('prime256v1')) }
        .to raise_error(DigitalId::Error)
      expect { described_class.decrypt("#{other_header}.#{rest}", key) }
        .to raise_error(DigitalId::Error)
      expect { described_class.decrypt("#{direct}.#{rest}", key) }
        .to raise_error(DigitalId::Error)
      expect { described_class.decrypt('not a jwe', key) }.to raise_error(DigitalId::Error)
    end
  end

  describe '.sign' do
    it 'makes an ES256 signature the public key verifies' do
      header, payload, signature = described_class.sign({ 'a' => 1 }, key:, header: {}).split('.')

      expect(JSON.parse(described_class.decode64(header))).to eq('alg' => 'ES256')
      expect(
        key.verify(
          'SHA256',
          described_class.der_signature(described_class.decode64(signature)),
          "#{header}.#{payload}",
        ),
      ).to eq(true)
    end
  end
end
