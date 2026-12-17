require 'rails_helper'

RSpec.describe NativeAppPage do
  subject(:page) do
    described_class.new(
      html:, controller_path:, path:, csrf_token: 'token', host: 'secure.example.gov',
    ).as_json
  end

  let(:controller_path) { 'two_factor_authentication/totp_verification' }
  let(:path) { '/login/two_factor/authenticator' }
  let(:html) do
    <<~HTML
      <html>
        <body>
          <header><form action="/logout" method="post"><input name="x" value="y"></form></header>
          <main>
            <noscript><h1>Turn on JavaScript</h1></noscript>
            <lg-step-indicator>
              <ol>
                <li class="step-indicator__step step-indicator__step--complete">
                  <span class="step-indicator__step-title">Getting started</span>
                  <span class="usa-sr-only">Completed</span></li>
                <li class="step-indicator__step step-indicator__step--current">
                  <span class="step-indicator__step-title">Verify your ID</span></li>
                <li class="step-indicator__step">
                  <span class="step-indicator__step-title">Secure your account</span></li>
              </ol>
            </lg-step-indicator>
            <div class="usa-alert usa-alert--error" role="alert">
              <div class="usa-alert__body"><p class="usa-alert__text">That code is
                not valid.</p></div>
            </div>
            <h1>Enter your one-time code</h1>
            <p>Open your app. <a href="/help">Get help<span class="usa-sr-only">(opens
              new tab)</span></a></p>
            <h2>What you need</h2>
            <ul><li>Your phone</li><li>Your app</li></ul>
            <dl><dt>Name:</dt><dd>FAKEY</dd><dt>State:</dt><dd>MT</dd></dl>
            <div class="personal-key-block"><strong class="personal-key-block__code">ABCD</strong>
              <strong class="personal-key-block__code">EFGH</strong></div>
            <style>.icon { mask: none; }</style>
            <form id="totp" action="/login/two_factor/authenticator" method="post">
              <input type="hidden" name="authenticity_token" value="abc">
              <div>
                <label for="code">One-time code</label>
                <div class="usa-hint" id="code-hint">Example: 123456</div>
                <input name="code" id="code" inputmode="numeric" maxlength="6" pattern="[0-9]{6}"
                  autocomplete="one-time-code" required aria-describedby="code-error code-hint">
                <span class="usa-error-message" id="code-error">Enter a code</span>
              </div>
              <div>
                <label for="ssn">Social Security number</label>
                <input name="doc_auth[ssn]" id="ssn" type="password">
                <div class="usa-hint">Example: 123-45-6789</div>
              </div>
              <fieldset>
                <legend>How you get your code</legend>
                <input type="radio" name="delivery" id="sms" value="sms" checked>
                <label for="sms">Text message
                  <span class="usa-radio__label-description">Rates may apply</span></label>
                <input type="radio" name="delivery" id="voice" value="voice">
                <label for="voice">Phone call</label>
              </fieldset>
              <label><input type="checkbox" name="remember_device" value="true" checked>
                Remember this browser</label>
              <select name="language" aria-label="Language"><option value="en">English</option>
                <option value="es" selected>Español</option></select>
              <button type="submit" class="usa-button usa-button--outline" name="resend"
                value="1">Send another code</button>
              <button type="submit" class="usa-button usa-button--big">Submit</button>
            </form>
            <a href="https://secure.example.gov/account">Your account</a>
            <a href="https://www.example.com/policy">Privacy</a>
            <a href="#top">Top</a>
          </main>
        </body>
      </html>
    HTML
  end

  it 'describes the page inside main' do
    expect(page).to eq(
      v: 2,
      screen: 'totp',
      path: '/login/two_factor/authenticator',
      csrf_token: 'token',
      heading: 'Enter your one-time code',
      alert: 'That code is not valid.',
      errors: ['Enter a code'],
      step: { current: 2, total: 3, label: 'Verify your ID' },
      body: [
        { type: 'text', text: 'Open your app. Get help' },
        { type: 'heading', text: 'What you need' },
        { type: 'list', items: ['Your phone', 'Your app'] },
        { type: 'facts',
          facts: [{ label: 'Name:', value: 'FAKEY' }, { label: 'State:', value: 'MT' }] },
        { type: 'code', text: 'ABCD-EFGH' },
      ],
      forms: [
        {
          id: 'totp',
          action: '/login/two_factor/authenticator',
          method: 'post',
          legend: 'How you get your code',
          fields: [
            { name: 'authenticity_token', type: 'hidden', value: 'abc', checked: false },
            {
              name: 'code',
              type: 'text',
              value: '',
              checked: false,
              label: 'One-time code',
              hint: 'Example: 123456',
              error: 'Enter a code',
              mask: 'code',
              input_mode: 'numeric',
              pattern: '[0-9]{6}',
              autocomplete: 'one-time-code',
              max_length: 6,
              required: true,
            },
            {
              name: 'doc_auth[ssn]',
              type: 'password',
              value: '',
              checked: false,
              label: 'Social Security number',
              hint: 'Example: 123-45-6789',
              mask: 'ssn',
              required: false,
            },
            {
              name: 'delivery',
              type: 'radio',
              value: 'sms',
              checked: true,
              label: 'Text message',
              hint: 'Rates may apply',
              group: 'How you get your code',
              required: false,
            },
            {
              name: 'delivery',
              type: 'radio',
              value: 'voice',
              checked: false,
              label: 'Phone call',
              group: 'How you get your code',
              required: false,
            },
            {
              name: 'remember_device',
              type: 'checkbox',
              value: 'true',
              checked: true,
              label: 'Remember this browser',
              required: false,
            },
            {
              name: 'language',
              type: 'select',
              value: 'es',
              checked: false,
              label: 'Language',
              required: false,
              options: [{ value: 'en', label: 'English' }, { value: 'es', label: 'Español' }],
            },
          ],
          submits: [
            { label: 'Send another code', name: 'resend', value: '1', primary: false },
            { label: 'Submit', primary: true },
          ],
        },
      ],
      links: [
        { text: 'Get help', href: '/help', external: false },
        { text: 'Your account', href: 'https://secure.example.gov/account', external: false },
        { text: 'Privacy', href: 'https://www.example.com/policy', external: true },
      ],
      script: false,
      webauthn: nil,
      capture: nil,
      data: {},
    )
  end

  context 'with fields whose format is known from what they are' do
    let(:html) do
      <<~HTML
        <main><form action="/verify/address">
          <input type="tel" name="idv_form[zipcode]">
          <input type="tel" name="new_phone_form[phone]">
          <input type="text" name="idv_form[city]">
          <input type="date" name="anything">
        </form></main>
      HTML
    end

    it 'names the format, and none where there is none' do
      expect(page[:forms].first[:fields].map { |field| field[:mask] })
        .to eq(['zip', 'phone', nil, 'date'])
    end
  end

  context 'with a page whose work is done by its own script' do
    let(:controller_path) { 'idv/socure/document_capture' }
    let(:html) { '<main><h1>Add photos of your ID</h1></main>' }

    it 'says so' do
      expect(page).to include(script: true, heading: 'Add photos of your ID')
    end
  end

  context 'with a page that asks the browser for a passkey' do
    let(:controller_path) { 'users/webauthn_setup' }
    let(:html) do
      <<~HTML
        <main><form id="webauthn-form" action="/webauthn_setup" method="post">
          <input type="hidden" name="user_id" value="258">
          <input type="hidden" name="user_email" value="person@example.com">
          <input type="hidden" name="user_challenge" value="[1,2,3]">
          <input type="hidden" name="exclude_credentials" value="YWJj/w==,ZGVm">
          <input type="hidden" name="platform_authenticator" value="true">
        </form></main>
      HTML
    end

    it 'gives the options in the form a native passkey API takes' do
      expect(page[:script]).to eq(false)
      expect(page[:webauthn]).to include(
        kind: 'create',
        rp_id: 'secure.example.gov',
        challenge: 'AQID',
        user: { id: 'AgEAAAAAAAA', name: 'person@example.com' },
        exclude: %w[YWJj_w ZGVm],
        platform: true,
        form: 0,
        encoding: 'base64',
      )
      expect(page[:webauthn][:fields]).to include(
        credential_id: 'webauthn_id',
        attestation_object: 'attestation_object',
        client_data_json: 'client_data_json',
      )
    end
  end

  context 'with a page that holds the document capture form' do
    let(:controller_path) { 'pages' }
    let(:html) { '<main><div id="document-capture-form"></div></main>' }

    it 'says it needs its script' do
      expect(page[:script]).to eq(true)
    end
  end

  context 'with a capture session and data from the controller' do
    subject(:page) do
      described_class.new(
        html: '<main></main>', controller_path: 'idv/hybrid_handoff',
        path: '/verify/hybrid_handoff',
        csrf_token: 'token', capture: { session: 'uuid', next: '/verify/link_sent' },
        extra_data: { identity_verified: false }
      ).as_json
    end

    it 'carries them' do
      expect(page).to include(
        screen: 'idv_document',
        capture: { session: 'uuid', next: '/verify/link_sent' },
        data: { identity_verified: false },
      )
    end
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

  context 'with a field whose choices come from a search' do
    let(:controller_path) { 'idv/in_person/location' }
    let(:html) do
      <<~HTML
        <main><form action="/verify/in_person/location" method="post">
          <label for="place">Address</label>
          <input id="place" name="usps_location" type="text"
            data-lookup-path="/verify/in_person/location/search" data-lookup-param="address">
          <button type="submit" class="usa-button usa-button--danger">Remove</button>
        </form></main>
      HTML
    end

    it 'says where the search is and what it takes, and a removal is never the main button' do
      form = page[:forms].first

      expect(form[:fields].first).to include(
        type: 'lookup',
        label: 'Address',
        lookup: { path: '/verify/in_person/location/search', param: 'address' },
      )
      expect(form[:submits]).to eq([{ label: 'Remove', primary: false }])
    end
  end

  context 'with a barcode' do
    let(:controller_path) { 'idv/in_person/ready_to_verify' }
    let(:html) do
      <<~HTML
        <main><div role="figure"><img src="data:image/png;base64,AAAA" alt="Barcode">
          <div><span class="usa-sr-only">Enrollment code:</span> 1234-5678-9012-3456</div>
        </div></main>
      HTML
    end

    it 'gives the number for an app to draw' do
      expect(page[:body]).to eq(
        [
          {
            type: 'barcode',
            format: 'code128',
            value: '1234567890123456',
            text: '1234-5678-9012-3456',
          },
        ],
      )
    end
  end

  context 'with the sign-in page, which offers a government employee ID' do
    subject(:page) do
      described_class.new(
        html:, controller_path:, path:, csrf_token: 'token', host: 'secure.example.gov',
        extra_links: [{ text: 'Authentication app', href: 'otpauth://totp/a?secret=B' }]
      ).as_json
    end

    let(:controller_path) { 'users/sessions' }
    let(:html) do
      <<~HTML
        <main><a href="https://secure.example.gov/login/piv_cac">Government employee ID</a>
          <a href="/sign_up/enter_email">Create an account</a>
          <form action="/login/two_factor/options" method="post">
            <input type="radio" name="selection" value="piv_cac" id="a"><label for="a">ID</label>
            <input type="radio" name="selection" value="sms" id="b"><label for="b">Text</label>
          </form></main>
      HTML
    end

    it 'leaves it out, says where to use one, and adds the links it is given' do
      expect(page[:links]).to eq(
        [
          { text: 'Create an account', href: '/sign_up/enter_email', external: false },
          { text: 'Authentication app', href: 'otpauth://totp/a?secret=B', external: true },
        ],
      )
      expect(page[:forms].first[:fields].map { |field| field[:value] }).to eq(['sms'])
      expect(page[:body]).to eq(
        [{ type: 'text', text: I18n.t('account.login.piv_cac_on_website') }],
      )
    end
  end

  context 'with navigation beside the main content and links that read the same' do
    subject(:page) do
      described_class.new(
        html:, controller_path:, path:, csrf_token: 'token', host: 'secure.example.gov',
        extra_forms: [{ id: 'sign_out', action: '/logout', method: 'delete' }]
      ).as_json
    end

    let(:controller_path) { 'accounts' }
    let(:html) do
      <<~HTML
        <body><nav><a href="/account/delete">Delete account</a></nav>
          <main>
            <a href="/manage/phone/1"><span aria-hidden="true">Manage</span>
              <span class="usa-sr-only">Manage: +1 202-555-0100</span></a>
            <a href="/manage/phone/2" aria-label="Manage the second phone">Manage</a>
            <form action="/x" method="post">
              <input type="text" name="dob[month]"><input type="text" name="dob[day]">
              <input type="text" name="dob[year]"><input type="text" name="user[dob]">
            </form>
          </main></body>
      HTML
    end

    it 'has the navigation, what each link is for, the form it is given, and each date part' do
      expect(page[:links]).to eq(
        [
          { text: 'Manage',
            label: 'Manage: +1 202-555-0100',
            href: '/manage/phone/1',
            external: false },
          { text: 'Manage',
            label: 'Manage the second phone',
            href: '/manage/phone/2',
            external: false },
          { text: 'Delete account', href: '/account/delete', external: false },
        ],
      )
      expect(page[:forms].last).to eq(id: 'sign_out', action: '/logout', method: 'delete')
      expect(page[:forms].first[:fields].map { |field| field[:mask] })
        .to eq(%w[month day year date])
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
