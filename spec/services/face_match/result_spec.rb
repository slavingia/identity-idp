require 'rails_helper'

RSpec.describe FaceMatch::Result do
  it 'passes when the faces match and the capture was judged live' do
    result = described_class.new(match: true, live: true)

    expect(result.passed?).to eq(true)
    expect(result.failure).to be_nil
  end

  it 'does not pass on a match alone while liveness is required' do
    result = described_class.new(match: true, live: nil)

    expect(result.passed?).to eq(false)
    expect(result.failure).to eq(:selfie_liveness_unavailable)
    expect(result.passed?(liveness_required: false)).to eq(true)
  end

  it 'never passes a capture judged not to be live' do
    result = described_class.new(match: true, live: false)

    expect(result.passed?(liveness_required: false)).to eq(false)
    expect(result.failure(liveness_required: false)).to eq(:selfie_not_live)
  end

  it 'does not pass faces that do not match' do
    expect(described_class.new(match: false, live: true).failure).to eq(:selfie_no_match)
    expect(described_class.new(match: nil, live: true).passed?).to eq(false)
  end

  it 'says a capture too poor to compare is a matter of quality' do
    result = described_class.new(match: false, usable: false)

    expect(result.passed?(liveness_required: false)).to eq(false)
    expect(result.failure).to eq(:selfie_quality)
    expect(described_class.new(match: false, usable: false, error: :image_dimensions).failure)
      .to eq(:selfie_quality)
  end

  it 'does not pass when the service could not answer' do
    result = described_class.new(match: true, live: true, error: :timeout)

    expect(result.failure).to eq(:selfie_unavailable)
  end
end
