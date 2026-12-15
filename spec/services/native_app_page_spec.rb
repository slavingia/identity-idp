require 'rails_helper'

RSpec.describe NativeAppPage do
  subject(:page) do
    described_class.new(html:, controller_path:, path:, csrf_token: 'token').as_json
  end

  let(:controller_path) { 'two_factor_authentication/totp_verification' }
  let(:path) { '/login/two_factor/authenticator' }
  let(:html) do
    <<~HTML
      <html>
        <body>
          <header><form action="/logout" method="post"><input name="x" value="y"></form></header>
          <main>
            <div class="usa-alert usa-alert--error" role="alert">
              <div class="usa-alert__body"><p class="usa-alert__text">That code is
                not valid.</p></div>
            </div>
            <h1>Enter your one-time code</h1>
            <form id="totp" action="/login/two_factor/authenticator" method="post">
              <input type="hidden" name="authenticity_token" value="abc">
              <input name="code" inputmode="numeric">
              <span class="usa-error-message">Enter a code</span>
              <input type="checkbox" name="remember_device" value="true" checked>
              <select name="language"><option value="en">English</option>
                <option value="es" selected>Español</option></select>
              <button type="submit">Submit</button>
            </form>
          </main>
        </body>
      </html>
    HTML
  end

  it 'describes the page inside main' do
    expect(page).to eq(
      v: 1,
      screen: 'totp',
      path: '/login/two_factor/authenticator',
      csrf_token: 'token',
      heading: 'Enter your one-time code',
      alert: 'That code is not valid.',
      errors: ['Enter a code'],
      forms: [
        {
          id: 'totp',
          action: '/login/two_factor/authenticator',
          method: 'post',
          fields: [
            { name: 'authenticity_token', type: 'hidden', value: 'abc', checked: false },
            { name: 'code', type: 'text', value: '', checked: false },
            { name: 'remember_device', type: 'checkbox', value: 'true', checked: true },
            { name: 'language', type: 'select', value: 'es', checked: false },
          ],
        },
      ],
      data: {},
    )
  end

  context 'with a form that overrides its method' do
    let(:html) do
      <<~HTML
        <main><form action="/login/two_factor/webauthn" method="post">
          <input type="hidden" name="_method" value="patch">
        </form></main>
      HTML
    end

    it 'reports the method the server will see' do
      expect(page[:forms].first[:method]).to eq('patch')
    end
  end

  context 'with a passkey prompt' do
    let(:controller_path) { 'two_factor_authentication/webauthn_verification' }
    let(:html) do
      <<~HTML
        <main><lg-webauthn-verify-button data-user-challenge="[1,2,3]"
          data-credentials='[{"id":"YWJj","transports":["internal"]}]'></lg-webauthn-verify-button>
        </main>
      HTML
    end

    it 'includes the challenge and the credentials' do
      expect(page[:screen]).to eq('webauthn')
      expect(page[:data]).to eq(
        user_challenge: [1, 2, 3],
        credentials: [{ 'id' => 'YWJj', 'transports' => ['internal'] }],
      )
    end
  end

  context 'with an authentication app secret' do
    let(:controller_path) { 'users/totp_setup' }
    let(:html) { '<main><code id="qr-code"> ABCD EFGH </code></main>' }

    it 'includes the secret' do
      expect(page[:data]).to eq(totp_secret: 'ABCD EFGH')
    end
  end

  context 'with backup codes' do
    let(:controller_path) { 'users/backup_code_setup' }
    let(:html) { '<main><code>aaaa-bbbb-cccc</code><code>dddd-eeee-ffff</code></main>' }

    it 'includes the codes' do
      expect(page[:data]).to eq(backup_codes: ['aaaa-bbbb-cccc', 'dddd-eeee-ffff'])
    end
  end

  context 'with sign-in methods that can be managed' do
    let(:controller_path) { 'accounts/two_factor_authentication' }
    let(:html) do
      <<~HTML
        <main><lg-manageable-authenticator unique-id="webauthn-7" configuration-name="This phone"
          api-url="/api/internal/two_factor_authentication/webauthn/7">
        </lg-manageable-authenticator></main>
      HTML
    end

    it 'lists them' do
      expect(page[:data]).to eq(
        authenticators: [
          {
            id: 'webauthn-7',
            name: 'This phone',
            remove: '/api/internal/two_factor_authentication/webauthn/7',
          },
        ],
      )
    end
  end

  context 'with a page that is not mapped' do
    let(:controller_path) { 'pages' }
    let(:html) { '<h1>Something else</h1>' }

    it 'is described as other' do
      expect(page).to include(screen: 'other', heading: 'Something else', forms: [])
    end
  end
end
