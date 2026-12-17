require 'rails_helper'

RSpec.describe Idv::PassportChipOffer do
  include PassportChipOfferHelper

  let(:user_agent) { PassportChipOfferHelper::IPHONE_USER_AGENT }
  let(:bucket) { :top_suggestion }
  let(:platforms) { ['iphone'] }
  let(:enabled) { true }

  subject(:offer) { described_class.new(user_agent:, bucket:) }

  before do
    allow(IdentityConfig.store).to receive_messages(
      passport_chip_in_app_enabled: enabled,
      native_app_attestation_enabled: true,
      passport_chip_offer_platforms: platforms,
    )
  end

  describe '#platform' do
    {
      'iphone' => PassportChipOfferHelper::IPHONE_USER_AGENT,
      'android' => PassportChipOfferHelper::ANDROID_USER_AGENT,
      'desktop' => PassportChipOfferHelper::DESKTOP_USER_AGENT,
    }.each do |platform, agent|
      it "is #{platform} for a browser on one" do
        expect(described_class.new(user_agent: agent, bucket:).platform).to eq(platform)
      end
    end

    it 'is nothing for an iPad, which cannot read a chip' do
      offer = described_class.new(user_agent: PassportChipOfferHelper::IPAD_USER_AGENT, bucket:)

      expect(offer.platform).to be_nil
      expect(offer.page?).to eq(false)
    end

    it 'is nothing when no browser is named' do
      expect(described_class.new(user_agent: nil, bucket:).platform).to be_nil
    end
  end

  context 'on an iPhone in the top suggestion bucket' do
    it 'suggests it at the top and where photographing an ID goes wrong' do
      expect(offer.top_suggestion?).to eq(true)
      expect(offer.recovery?).to eq(true)
      expect(offer.desktop_link?).to eq(false)
      expect(offer.page?).to eq(true)
    end
  end

  context 'on an iPhone in the recovery bucket' do
    let(:bucket) { :recovery_only }

    it 'offers it only where photographing an ID goes wrong' do
      expect(offer.top_suggestion?).to eq(false)
      expect(offer.recovery?).to eq(true)
      expect(offer.page?).to eq(true)
    end
  end

  [:control, nil].each do |outside|
    context "on an iPhone with the bucket #{outside.inspect}" do
      let(:bucket) { outside }

      it 'offers nothing' do
        expect(offer.top_suggestion?).to eq(false)
        expect(offer.recovery?).to eq(false)
        expect(offer.desktop_link?).to eq(false)
        expect(offer.page?).to eq(false)
      end
    end
  end

  context 'on an Android phone' do
    let(:user_agent) { PassportChipOfferHelper::ANDROID_USER_AGENT }

    it 'offers nothing by default' do
      expect(offer.eligible?).to eq(false)
      expect(offer.page?).to eq(false)
    end

    context 'when Android is among the platforms' do
      let(:platforms) { %w[iphone android] }

      it 'is offered as on an iPhone' do
        expect(offer.top_suggestion?).to eq(true)
        expect(offer.recovery?).to eq(true)
      end
    end
  end

  context 'on a computer' do
    let(:user_agent) { PassportChipOfferHelper::DESKTOP_USER_AGENT }

    it 'offers nothing by default' do
      expect(offer.eligible?).to eq(false)
      expect(offer.page?).to eq(false)
    end

    context 'when desktop is among the platforms' do
      let(:platforms) { %w[iphone desktop] }

      it 'offers the link to the page with the QR code, and nothing else' do
        expect(offer.desktop_link?).to eq(true)
        expect(offer.top_suggestion?).to eq(false)
        expect(offer.recovery?).to eq(false)
        expect(offer.page?).to eq(true)
      end
    end
  end

  context 'when the passport chip path is off' do
    let(:enabled) { false }

    it 'offers nothing' do
      expect(offer.eligible?).to eq(false)
      expect(offer.page?).to eq(false)
    end
  end
end
