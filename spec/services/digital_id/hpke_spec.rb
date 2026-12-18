require 'rails_helper'

RSpec.describe DigitalId::Hpke do
  # RFC 9180 appendix A.3.1: DHKEM(P-256, HKDF-SHA256), HKDF-SHA256, AES-128-GCM, base mode
  def bytes(hex)
    [hex].pack('H*')
  end

  def ec_key(private_hex, public_hex)
    OpenSSL::PKey::EC.new(
      OpenSSL::ASN1::Sequence.new(
        [
          OpenSSL::ASN1::Integer.new(1),
          OpenSSL::ASN1::OctetString.new(bytes(private_hex)),
          OpenSSL::ASN1::ObjectId.new('prime256v1', 0, :EXPLICIT),
          OpenSSL::ASN1::BitString.new(bytes(public_hex), 1, :EXPLICIT),
        ],
      ).to_der,
    )
  end

  let(:info) { bytes('4f6465206f6e2061204772656369616e2055726e') }
  let(:enc) do
    bytes(
      '04a92719c6195d5085104f469a8b9814d5838ff72b60501e2c4466e5e67b325' \
      'ac98536d7b61a1af4b78e5b7f951c0900be863c403ce65c9bfcb9382657222d18c4',
    )
  end
  let(:recipient_public) do
    '04fe8c19ce0905191ebc298a9245792531f26f0cece2460639e8bc39cb7f70' \
      '6a826a779b4cf969b8a0e539c7f62fb3d30ad6aa8f80e30f1d128aafd68a2ce72ea0'
  end
  let(:recipient_key) do
    ec_key('f3ce7fdae57e1a310d87f1ebbde6f328be0a99cdbcadf4d6589cf29de4b8ffd2', recipient_public)
  end
  let(:ephemeral_key) do
    ec_key('4995788ef4b9d6132b249ce59a77281493eb39af373d236a1fe415cb0c2d7beb', enc.unpack1('H*'))
  end
  let(:plaintext) { bytes('4265617574792069732074727574682c20747275746820626561757479') }
  let(:aad) { bytes('436f756e742d30') }
  let(:ciphertext) do
    bytes(
      '5ad590bb8baa577f8619db35a36311226a896e7342a6d836d8b7bcd2f20b6c7f' \
      '9076ac232e3ab2523f39513434',
    )
  end

  it 'derives the shared secret, key and nonce of the RFC' do
    shared_secret = described_class.decap(enc, recipient_key)
    key, nonce = described_class.key_schedule(shared_secret, info)

    expect(shared_secret.unpack1('H*')).to eq(
      'c0d26aeab536609a572b07695d933b589dcf363ff9d93c93adea537aeabb8cb8',
    )
    expect(key.unpack1('H*')).to eq('868c066ef58aae6dc589b6cfdd18f97e')
    expect(nonce.unpack1('H*')).to eq('4e0bc5018beba4bf004cca59')
  end

  it 'opens the first ciphertext of the RFC' do
    expect(
      described_class.open(recipient_key:, enc:, info:, ciphertext:, aad:),
    ).to eq(plaintext)
  end

  it 'seals to the same bytes as the RFC when given its ephemeral key' do
    expect(
      described_class.seal(
        recipient_public_key: recipient_key, info:, plaintext:, aad:, ephemeral_key:,
      ),
    ).to eq([enc, ciphertext])
  end

  it 'refuses a ciphertext that was changed, other info, or another key' do
    changed = ciphertext.dup
    changed.setbyte(0, changed.getbyte(0) ^ 1)
    other_key = OpenSSL::PKey::EC.generate('prime256v1')

    [
      { ciphertext: changed },
      { info: 'other' },
      { recipient_key: other_key },
      { enc: enc.byteslice(0, 64) },
    ].each do |change|
      expect do
        described_class.open(**{ recipient_key:, enc:, info:, ciphertext:, aad: }.merge(change))
      end.to raise_error(DigitalId::Error)
    end
  end
end
