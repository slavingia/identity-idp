require 'rails_helper'

RSpec.describe PasskeySignInComponent, type: :component do
  let(:user_challenge) { [1, 2, 3] }
  let(:options) { { user_challenge: } }
  let(:content) { 'Sign in with a passkey' }

  subject(:rendered) do
    render_inline PasskeySignInComponent.new(**options).with_content(content)
  end

  it 'renders element with the challenge' do
    element = rendered.css('lg-passkey-sign-in').first

    expect(element.attr('data-user-challenge')).to eq('[1,2,3]')
  end

  it 'renders a form which submits to the passkey sign-in endpoint' do
    form = rendered.css('lg-passkey-sign-in form').first

    expect(form.attr('action')).to eq(login_passkey_path)
    expect(form.attr('method')).to eq('post')
  end

  it 'renders hidden fields' do
    expect(rendered).to have_field('credential_id', type: :hidden, with: '')
    expect(rendered).to have_field('authenticator_data', type: :hidden, with: '')
    expect(rendered).to have_field('signature', type: :hidden, with: '')
    expect(rendered).to have_field('client_data_json', type: :hidden, with: '')
    expect(rendered).to have_field('webauthn_error', type: :hidden, with: '')
  end

  it 'renders a button which is hidden until support is detected by JavaScript' do
    button = rendered.css('button.passkey-sign-in__button').first

    expect(button.text.strip).to eq(content)
    expect(button.attr('type')).to eq('button')
    expect(button.has_attribute?('hidden')).to eq(true)
  end

  context 'with button options' do
    let(:options) { super().merge(button_options: { full_width: true, class: 'example' }) }

    it 'renders the button with the options' do
      expect(rendered).to have_css(
        'button.passkey-sign-in__button.example.usa-button--full-width',
        visible: :all,
      )
    end
  end

  context 'with tag options' do
    let(:options) { super().merge(class: 'example', data: { foo: 'bar' }) }

    it 'renders with additional attributes' do
      expect(rendered).to have_css('lg-passkey-sign-in.example[data-user-challenge][data-foo]')
    end
  end
end
