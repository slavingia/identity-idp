require 'rails_helper'

RSpec.describe ApplicationHelper do
  describe '#logo_image_tag' do
    subject(:rendered) { helper.logo_image_tag(width: 111, height: 15) }

    context 'with dark mode off' do
      before { allow(IdentityConfig.store).to receive(:dark_mode_enabled).and_return(false) }

      it 'renders the logo alone' do
        expect(rendered).to have_css('img[alt="Login.gov"][width="111"][src*="logo"]')
        expect(rendered).not_to have_css('picture')
      end
    end

    context 'with dark mode on' do
      before { allow(IdentityConfig.store).to receive(:dark_mode_enabled).and_return(true) }

      it 'offers the white logo to a device that prefers dark' do
        expect(rendered).to have_css(
          'picture source[media="(prefers-color-scheme: dark)"][srcset*="logo-white"]',
        )
        expect(rendered).to have_css('picture img[alt="Login.gov"][width="111"]')
      end
    end
  end

  describe '#title' do
    let(:assigned_title) { nil }
    subject(:title) { helper.title }

    before do
      helper.title = assigned_title if assigned_title
    end

    context 'with a title assigned' do
      let(:assigned_title) { 'example' }

      it 'returns the assigned title' do
        expect(title).to eq(assigned_title)
      end
    end

    context 'without a title assigned' do
      let(:raise_on_missing_title) { nil }

      before do
        allow(IdentityConfig.store).to receive(:raise_on_missing_title)
          .and_return(raise_on_missing_title)
      end

      context 'configured not to raise on missing title' do
        let(:raise_on_missing_title) { false }

        it 'returns an empty string' do
          expect(title).to eq('')
        end

        it 'notices an error' do
          expect(NewRelic::Agent).to receive(:notice_error).with(
            instance_of(ApplicationHelper::MissingTitleError),
          )

          title
        end
      end

      context 'configured to raise on missing title' do
        let(:raise_on_missing_title) { true }

        it 'raises an error' do
          expect { title }.to raise_error(ApplicationHelper::MissingTitleError)
        end
      end
    end
  end

  describe '#title=' do
    let(:title) { 'example' }

    it 'assigns the title region content' do
      helper.title = title

      expect(helper.view_flow.get(:title)).to eq(title)
    end
  end

  describe '#idv_requested?' do
    subject(:idv_requested?) { helper.idv_requested? }

    before do
      allow(helper).to receive(:resolved_authn_context_result)
        .and_return(double(identity_proofing?: identity_proofing))
    end

    context 'when the resolved authn context requires identity proofing' do
      let(:identity_proofing) { true }

      it { is_expected.to eq(true) }
    end

    context 'when the resolved authn context does not require identity proofing' do
      let(:identity_proofing) { false }

      it { is_expected.to eq(false) }
    end
  end
end
