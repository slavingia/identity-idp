require 'rails_helper'

RSpec.describe SealedFacts::Signer do
  subject(:signer) do
    described_class.new(private_key:, issuer:, lifetime_days: 30, max_seals: 16, now:)
  end

  let(:private_key) { OpenSSL::PKey::EC.generate('prime256v1') }
  let(:issuer) { 'https://idp.example.gov/' }
  let(:now) { Time.zone.parse('2026-12-18 15:04:05 UTC') }
  let(:day) { Time.zone.parse('2026-12-18 00:00:00 UTC').to_i }
  let(:seals) { Array.new(3) { seal } }

  def seal
    point = OpenSSL::PKey::EC.generate('prime256v1').public_key
    Base64.urlsafe_encode64(point.to_octet_string(:compressed), padding: false)
  end

  def decode(part)
    Base64.urlsafe_decode64(part)
  end

  describe '#sign' do
    subject(:signed) { signer.sign(fact: 'agi', year: 2025, status: 'joint', seals:) }

    it 'returns one token for each seal, in order, with the day they expire' do
      expect(signed[:tokens].size).to eq(3)
      expect(signed[:expires_at]).to eq(day + 30.days.to_i)
      expect(signed[:tokens].map { |token| JSON.parse(decode(token.split('.')[1]))['seal'] })
        .to eq(seals)
    end

    it 'writes the header and claims byte for byte as a checker rebuilds them' do
      header, claims, = signed[:tokens].first.split('.')

      expect(decode(header)).to eq(
        %({"alg":"ES256","typ":"sealed-fact+jwt","kid":"#{signer.key_id}"}),
      )
      expect(decode(claims)).to eq(
        %({"iss":"https://idp.example.gov/","fact":"agi","year":2025,"status":"joint",) +
        %("seal":"#{seals.first}","iat":#{day},"exp":#{day + 30.days.to_i}}),
      )
    end

    it 'dates a seal by the day, so the date cannot tell two seals apart' do
      later = described_class.new(
        private_key:, issuer:, lifetime_days: 30, max_seals: 16, now: now + 6.hours
      ).sign(fact: 'agi', year: 2025, status: 'joint', seals:)

      expect(JSON.parse(decode(later[:tokens].first.split('.')[1]))['iat']).to eq(day)
    end

    it 'signs with ES256 as a JWS carries it: r and s, 32 bytes each' do
      header, claims, signature = signed[:tokens].first.split('.')
      raw = decode(signature)
      der = OpenSSL::ASN1::Sequence.new(
        [raw.byteslice(0, 32), raw.byteslice(32, 32)].map do |half|
          OpenSSL::ASN1::Integer.new(OpenSSL::BN.new(half, 2))
        end,
      ).to_der

      expect(raw.bytesize).to eq(64)
      expect(private_key.verify(OpenSSL::Digest.new('SHA256'), der, "#{header}.#{claims}"))
        .to eq(true)
    end

    it 'has no place for a figure' do
      expect(described_class.instance_method(:sign).parameters.map(&:last))
        .to contain_exactly(:fact, :year, :status, :seals)
    end

    context 'with something that is not a seal' do
      let(:good) { seal }

      {
        'no seals' => -> { [] },
        'something that is not a list' => -> { good },
        'the same seal twice' => -> { [good, good] },
        'more seals than one request may hold' => -> { Array.new(17) { seal } },
        'padding' => -> { ["#{good}="] },
        'an uncompressed point' => lambda {
          [Base64.urlsafe_encode64(([4] + ([0] * 32)).pack('C*'), padding: false)]
        },
        'a point that is not on the curve' => lambda {
          [Base64.urlsafe_encode64(([2] + ([255] * 32)).pack('C*'), padding: false)]
        },
        'a number' => -> { [45_050] },
        'nothing' => -> { [nil] },
      }.each do |name, value|
        it "refuses #{name}" do
          expect do
            signer.sign(fact: 'agi', year: 2025, status: 'single', seals: instance_exec(&value))
          end.to raise_error(described_class::InvalidRequest)
        end
      end
    end

    [
      ['a fact it does not know', { fact: 'wages' }],
      ['a year sent as text', { year: '2025' }],
      ['a year in the future', { year: 2027 }],
      ['a year too far back', { year: 2018 }],
      ['a return type it does not know', { status: 'other' }],
    ].each do |name, change|
      it "refuses #{name}" do
        request = { fact: 'agi', year: 2025, status: 'single', seals: }.merge(change)

        expect { signer.sign(**request) }.to raise_error(described_class::InvalidRequest)
      end
    end
  end

  describe '#jwk' do
    it 'is the public half of the key, named by a short id that depends on the key alone' do
      jwk = signer.jwk
      point = private_key.public_key.to_octet_string(:uncompressed)

      expect(jwk).to include(kty: 'EC', crv: 'P-256', use: 'sig', alg: 'ES256')
      expect(decode(jwk[:x])).to eq(point.byteslice(1, 32))
      expect(decode(jwk[:y])).to eq(point.byteslice(33, 32))
      expect(jwk[:kid]).to match(/\A[A-Za-z0-9_-]{20}\z/)
      expect(jwk).not_to have_key(:d)
    end
  end
  describe 'the facts it signs' do
    {
      'ssa_earnings' => 2025,
      'va_rating' => 2026,
      'medicare_b' => 2026,
      'medicaid_ut' => 2026,
    }.each do |fact, year|
      it "signs #{fact} as current and names it in the claims" do
        token = signer.sign(fact:, year:, status: 'current', seals:)[:tokens].first
        claims = JSON.parse(Base64.urlsafe_decode64(token.split('.')[1]))

        expect(claims.slice('fact', 'year', 'status')).to eq(
          'fact' => fact, 'year' => year, 'status' => 'current',
        )
      end

      it "refuses #{fact} with a return type" do
        expect { signer.sign(fact:, year:, status: 'joint', seals:) }
          .to raise_error(SealedFacts::Signer::InvalidRequest, 'status')
      end
    end

    it 'refuses an income as current' do
      expect { signer.sign(fact: 'agi', year: 2025, status: 'current', seals:) }
        .to raise_error(SealedFacts::Signer::InvalidRequest, 'status')
    end
  end
end
