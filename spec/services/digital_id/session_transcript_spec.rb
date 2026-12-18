require 'rails_helper'

RSpec.describe DigitalId::SessionTranscript do
  describe '.openid4vp_dcapi' do
    # The example of OpenID4VP 1.0 appendix B.2.6.2
    it 'encodes to the example in OpenID4VP' do
      transcript = described_class.openid4vp_dcapi(
        origin: 'https://example.com',
        nonce: 'exc7gBkxjx1rdc9udRrveKvSsJIq80avlXeLHhGwqtA',
        jwk_thumbprint: ['4283ec927ae0f208daaa2d026a814f2b22dca52cf85ffa8f3f8626c6bd669047']
          .pack('H*'),
      )

      expect(CBOR.encode(transcript).unpack1('H*')).to eq(
        '83f6f682764f70656e4944345650444341504948616e646f7665725820fbece366f4' \
        '212f9762c74cfdbf83b8c69e371d5d68cea09cb4c48ca6daab761a',
      )
    end
  end

  describe '.iso_dcapi' do
    it 'hashes the encryption info as sent and the origin' do
      transcript = described_class.iso_dcapi(encryption_info: 'abc', origin: 'https://example.com')

      info = CBOR.encode(%w[abc https://example.com])

      expect(transcript).to eq([nil, nil, ['dcapi', OpenSSL::Digest::SHA256.digest(info)]])
      expect(transcript).not_to eq(
        described_class.iso_dcapi(encryption_info: 'abc', origin: 'https://other.example'),
      )
    end
  end

  describe '.apple_in_app' do
    it 'follows the structure Apple documents' do
      transcript = described_class.apple_in_app(
        nonce: 'n'.b, merchant_id: 'merchant.example', team_id: 'TEAM123456',
        public_key_hash: 'h' * 32
      )

      expect(transcript).to eq(
        [
          nil, nil,
          ['AppleIdentityPresentment_1.0', 'n'.b, 'merchant.example', 'TEAM123456', 'h' * 32]
        ],
      )
      expect(CBOR.decode(CBOR.encode(transcript))[2][1].encoding).to eq(Encoding::BINARY)
    end
  end
  it 'writes an origin as text whatever encoding the string carries' do
    marked_as_bytes = 'https://example.com'.b

    expect(described_class.iso_dcapi(encryption_info: 'abc', origin: marked_as_bytes))
      .to eq(described_class.iso_dcapi(encryption_info: 'abc', origin: 'https://example.com'))
    expect(
      described_class.openid4vp_dcapi(origin: marked_as_bytes, nonce: 'n'.b, jwk_thumbprint: nil),
    ).to eq(
      described_class.openid4vp_dcapi(
        origin: 'https://example.com', nonce: 'n', jwk_thumbprint: nil,
      ),
    )
  end
end
