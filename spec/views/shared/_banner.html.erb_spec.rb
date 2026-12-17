require 'rails_helper'

RSpec.describe 'shared/_banner.html.erb' do
  let(:sp_with_logo) do
    build_stubbed(
      :service_provider, logo: 'generic.svg', friendly_name: 'Best SP ever'
    )
  end
  let(:decorated_sp_session) do
    ServiceProviderSession.new(
      sp: sp_with_logo,
      view_context: '',
      sp_session: {},
      service_provider_request: nil,
    )
  end

  before do
    allow(view).to receive(:decorated_sp_session).and_return(decorated_sp_session)
    allow(view).to receive(:current_sp).and_return(sp_with_logo)
  end

  it 'properly HTML escapes the secure notification' do
    render

    expect(rendered).to_not have_content('<strong>')
  end

  context 'with the official banner turned off' do
    before { allow(IdentityConfig.store).to receive(:official_banner_enabled).and_return(false) }

    it 'leaves out the official government banner' do
      render

      expect(rendered).not_to have_css('.usa-banner')
      expect(rendered).not_to have_content(t('shared.banner.official_site'))
    end

    it 'still renders the page header' do
      render

      expect(rendered).to have_css('.page-header')
    end

    context 'on a non-production site' do
      before { allow(FeatureManagement).to receive(:show_demo_banner?).and_return(true) }

      it 'still says the site is not real' do
        render

        expect(rendered).to have_content(t('shared.banner.fake_site'))
      end
    end
  end

  context 'with the official banner on' do
    before { allow(IdentityConfig.store).to receive(:official_banner_enabled).and_return(true) }

    it 'renders the official government banner' do
      render

      expect(rendered).to have_css('.usa-banner')
      expect(rendered).to have_content(t('shared.banner.official_site'))
    end
  end
end
