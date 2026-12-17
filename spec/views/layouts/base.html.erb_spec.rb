require 'rails_helper'

RSpec.describe 'layouts/base.html.erb' do
  before do
    view.title = 'Example'
  end

  it 'includes expected OpenGraph metadata' do
    render

    expect(rendered).to have_css('meta[name="og:site_name"][content~=""]', visible: false)
  end

  context 'with dark mode off' do
    before { allow(IdentityConfig.store).to receive(:dark_mode_enabled).and_return(false) }

    it 'stays in light mode' do
      render

      expect(rendered).not_to have_css('html.dark-mode', visible: false)
      expect(rendered).not_to have_css('meta[name="color-scheme"]', visible: false)
      expect(rendered).to have_css('meta[name="theme-color"][content="#ffffff"]', visible: false)
    end
  end

  context 'with dark mode on' do
    before { allow(IdentityConfig.store).to receive(:dark_mode_enabled).and_return(true) }

    it 'follows the device appearance' do
      render

      expect(rendered).to have_css('html.no-js.dark-mode', visible: false)
      expect(rendered).to have_css(
        'meta[name="color-scheme"][content="light dark"]',
        visible: false,
      )
      expect(rendered).to have_css(
        'meta[name="theme-color"][content="#121212"][media="(prefers-color-scheme: dark)"]',
        visible: false,
      )
    end
  end
end
