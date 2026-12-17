require 'rails_helper'

RSpec.describe 'layouts/nds/base.html.erb' do
  before do
    view.title = 'Example'
  end

  context 'with dark mode off' do
    before { allow(IdentityConfig.store).to receive(:dark_mode_enabled).and_return(false) }

    it 'stays in light mode and does not load the dark stylesheet' do
      render

      expect(rendered).not_to have_css('html.dark-mode', visible: false)
      expect(rendered).not_to have_css('meta[name="color-scheme"]', visible: false)
      expect(rendered).not_to have_css('link[href*="nds_dark_mode"]', visible: false)
    end
  end

  context 'with dark mode on' do
    before { allow(IdentityConfig.store).to receive(:dark_mode_enabled).and_return(true) }

    it 'loads the dark stylesheet for devices that prefer dark' do
      render

      expect(rendered).to have_css('html.no-js.dark-mode', visible: false)
      expect(rendered).to have_css(
        'meta[name="color-scheme"][content="light dark"]',
        visible: false,
      )
      expect(rendered).to have_css(
        'link[href*="nds_dark_mode"][media="(prefers-color-scheme: dark)"]',
        visible: false,
      )
    end
  end
end
