require 'rails_helper'

RSpec.describe SealedFacts::Challenge do
  let(:access_token) { SecureRandom.hex }

  it 'reads back a challenge it issued to the same access token' do
    freeze_time do
      value = described_class.issue(access_token:)

      expect(described_class.read(value, access_token:)).to eq(
        'value' => value,
        'issued_at' => Time.zone.now.to_i,
      )
    end
  end

  it 'does not know a challenge issued to another access token' do
    value = described_class.issue(access_token:)

    expect(described_class.read(value, access_token: SecureRandom.hex)).to be_nil
  end

  it 'does not know a challenge whose time was changed' do
    issued_at, mac = described_class.issue(access_token:).split('.')

    expect(described_class.read("#{issued_at.to_i + 600}.#{mac}", access_token:)).to be_nil
  end

  it 'does not know something it never issued' do
    ['', nil, 'abc', "#{Time.zone.now.to_i}.#{'A' * 43}", 1].each do |value|
      expect(described_class.read(value, access_token:)).to be_nil
    end
  end

  it 'leaves it to the verifier to say whether a challenge is still current' do
    value = described_class.issue(access_token:, now: 1.hour.ago)

    expect(described_class.read(value, access_token:)['issued_at']).to eq(1.hour.ago.to_i)
  end
end
