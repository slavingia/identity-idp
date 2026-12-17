# frozen_string_literal: true

# Describes a rendered page as data for a native app: the heading, the alert,
# the errors and the forms with every field the HTML form has, so that the app
# posts exactly what a browser would without reading markup itself. From
# version 2 it also carries what an app needs to draw a page it has never
# seen: each field's label, hint, error and format, the buttons, the step, the
# page's text and its links.
class NativeAppPage
  VERSION = 2

  SCREENS = {
    'accounts' => 'account',
    'accounts/two_factor_authentication' => 'methods',
    'banned_user' => 'blocked',
    'idv/address' => 'idv_address',
    'idv/agreement' => 'idv_agreement',
    'idv/by_mail/enter_code' => 'idv_enter_letter_code',
    'idv/by_mail/letter_enqueued' => 'idv_letter_sent',
    'idv/by_mail/request_letter' => 'idv_request_letter',
    'idv/cancellations' => 'idv_cancel',
    'idv/choose_id_type' => 'idv_document',
    'idv/document_capture' => 'idv_document_capture',
    'idv/enter_password' => 'idv_enter_password',
    'idv/how_to_verify' => 'idv_how_to_verify',
    'idv/hybrid_handoff' => 'idv_document',
    'idv/in_person/address' => 'idv_in_person_address',
    'idv/in_person/choose_id_type' => 'idv_in_person_choose_id',
    'idv/in_person/passport' => 'idv_in_person_passport',
    'idv/in_person/location' => 'idv_in_person_location',
    'idv/in_person/ready_to_verify' => 'idv_in_person_ready',
    'idv/in_person/ssn' => 'idv_ssn',
    'idv/in_person/state_id' => 'idv_in_person_state_id',
    'idv/in_person/verify_info' => 'idv_verify_info',
    'idv/link_sent' => 'idv_document_waiting',
    'idv/otp_verification' => 'idv_phone_code',
    'idv/personal_key' => 'idv_personal_key',
    'idv/phone' => 'idv_phone',
    'idv/phone_errors' => 'idv_phone_error',
    'idv/session_errors' => 'idv_error',
    'idv/ssn' => 'idv_ssn',
    'idv/verify_info' => 'idv_verify_info',
    'idv/welcome' => 'idv_welcome',
    'sign_in_security_check_failed' => 'blocked',
    'sign_up/completions' => 'completed',
    'sign_up/email_confirmations' => 'confirm_email',
    'sign_up/emails' => 'verify_email',
    'sign_up/passwords' => 'enter_password',
    'sign_up/registrations' => 'enter_email',
    'two_factor_authentication/backup_code_verification' => 'backup_code',
    'two_factor_authentication/options' => 'options',
    'two_factor_authentication/otp_verification' => 'sms',
    'two_factor_authentication/totp_verification' => 'totp',
    'two_factor_authentication/webauthn_verification' => 'webauthn',
    'users/backup_code_setup' => 'backup_codes',
    'users/delete' => 'delete_account',
    'users/phone_setup' => 'phone_setup',
    'users/piv_cac_authentication_setup' => 'piv_cac_setup',
    'users/second_mfa_reminder' => 'second_method',
    'users/sessions' => 'sign_in',
    'users/totp_setup' => 'totp_setup',
    'users/two_factor_authentication_setup' => 'methods_setup',
    'users/webauthn_setup' => 'webauthn_setup',
  }.freeze
  OTHER_SCREEN = 'other'

  # Pages whose work is done by their own script, by another site, or by the
  # browser itself, which a description cannot stand in for: photographing an
  # ID in the browser, and a government employee ID, which is a certificate the
  # browser presents to another host.
  SCRIPT_CONTROLLERS = [
    'idv/document_capture',
    'idv/hybrid_mobile',
    'idv/incode',
    'idv/socure',
    'two_factor_authentication/piv_cac_verification',
    'users/piv_cac_authentication_setup',
    'users/piv_cac_login',
  ].freeze
  SCRIPT_SELECTOR = '#document-capture-form'

  FIELD_TYPES = %w[
    checkbox date email hidden lookup number password radio select tel text textarea
  ].freeze

  # The same choices the website's own script makes when it asks a browser
  # for a passkey or a security key.
  WEBAUTHN_ALGORITHMS = [-7, -35, -36, -37, -38, -39, -257].freeze
  WEBAUTHN_TIMEOUT = 800_000

  # The parts of a date that is asked for as three fields each have their own
  # name, so that a client does not format one part as a whole date.
  MASKS = {
    'ssn' => /\[ssn\]\z/,
    'zip' => /zip/,
    'month' => /\[month\]\z/,
    'day' => /\[day\]\z/,
    'year' => /\[year\]\z/,
    'date' => /\[dob\]|date_of_birth/,
    'phone' => /phone\]?\z/,
    'code' => /(\A|\[)(code|otp|personal_key|backup_code)\]?\z/,
  }.freeze

  # A government employee ID is not offered to an app: see SCRIPT_CONTROLLERS
  NOT_OFFERED_PATH = %r{/piv_cac(\z|[/_?])|/present_piv_cac}
  NOT_OFFERED_VALUES = %w[piv_cac].freeze

  BODY_SELECTOR = 'h2, h3, p, ul, ol, dl, code, .personal-key-block, [role="figure"]'
  BODY_EXCLUDED = 'label, legend, button, select, nav, lg-step-indicator, ' \
                  '.usa-alert, [role="alert"], .usa-hint, .usa-error-message, [hidden]'
  UNSEEN_SELECTOR = '.usa-sr-only'
  NOT_CONTENT_SELECTOR = 'noscript, script, style, template'
  CHOICE_HINT_SELECTOR = '.usa-checkbox__label-description, .usa-radio__label-description'
  SUBMIT_SELECTOR = 'button[type="submit"], button:not([type]), input[type="submit"]'
  SECONDARY_BUTTON = /usa-button--(unstyled|outline|tertiary)/
  DANGER_BUTTON = /usa-button--danger|account__danger-action/

  FIELD_SELECTOR = 'input[name], select[name], textarea[name]'
  ALERT_SELECTOR = '[role="alert"], .usa-alert'
  ERROR_SELECTOR = '.usa-error-message'

  # @param [Hash, nil] capture The document step an app does itself, when this is it
  # @param [Hash] extra_data What the controller adds to the page's data
  # @param [Array<Hash>] extra_links Links the controller adds to the page's own
  # @param [Array<Hash>] extra_forms Forms that are outside the page's main content
  def initialize(html:, controller_path:, path:, csrf_token:, host: nil, capture: nil,
                 extra_data: {}, extra_links: [], extra_forms: [])
    @html = html
    @controller_path = controller_path
    @path = path
    @csrf_token = csrf_token
    @host = host
    @capture = capture
    @extra_data = extra_data
    @extra_forms = extra_forms
    @extra_links = extra_links.map { |link| { external: external?(link[:href]), **link } }
  end

  def as_json(*)
    {
      v: VERSION,
      screen:,
      path:,
      csrf_token:,
      heading: text_of(scope.at_css('h1')),
      alert: text_of(scope.at_css(ALERT_SELECTOR)),
      errors: scope.css(ERROR_SELECTOR).filter_map { |node| text_of(node) },
      step:,
      body:,
      forms: scope.css('form').map { |form| form_data(form) } + extra_forms,
      links:,
      script: script?,
      webauthn:,
      capture:,
      data:,
    }
  end

  def script?
    SCRIPT_CONTROLLERS.any? do |prefix|
      controller_path == prefix || controller_path.start_with?("#{prefix}/")
    end || scope.at_css(SCRIPT_SELECTOR).present?
  end

  def screen
    SCREENS.fetch(controller_path, OTHER_SCREEN)
  end

  # What a native passkey API needs to do what the page's script does in a
  # browser, and the name of the form field each part of the answer is posted
  # in, encoded the way the page's script encodes it.
  def webauthn
    webauthn_assertion || webauthn_registration
  end

  private

  attr_reader :html, :controller_path, :path, :csrf_token, :host, :capture, :extra_data,
              :extra_links, :extra_forms

  def document
    @document ||= Nokogiri::HTML5(html)
  end

  def scope
    @scope ||= (document.at_css('main') || document).tap do |node|
      node.css(NOT_CONTENT_SELECTOR).each(&:remove)
    end
  end

  # The words a person sees: text meant only for a screen reader is left out
  def text_of(node)
    return if node.nil?
    return node.text.squish.presence if node.at_css(UNSEEN_SELECTOR).nil?

    seen = node.dup
    seen.css(UNSEEN_SELECTOR).each(&:remove)
    seen.text.squish.presence
  end

  def form_data(form)
    fields = form.css(FIELD_SELECTOR).filter_map do |field|
      field_data(field) if !not_offered?(field)
    end
    method_override = fields.find { |field| field[:name] == '_method' }

    {
      id: form['id'].to_s,
      action: form['action'].to_s,
      method: (method_override&.dig(:value) || form['method'] || 'get').downcase,
      legend: text_of(form.at_css('legend')),
      fields:,
      submits: submits(form),
    }
  end

  def not_offered?(field)
    %w[radio checkbox].include?(field['type']) && NOT_OFFERED_VALUES.include?(field['value'])
  end

  def field_data(field)
    type = field.name == 'input' ? (field['type'] || 'text') : field.name
    type = 'lookup' if field['data-lookup-path']
    base = {
      name: field['name'],
      type:,
      value: field_value(field),
      checked: field.key?('checked'),
    }
    return base if type == 'hidden'

    base.merge(field_description(field, type))
  end

  def field_description(field, type)
    described_by = described_by(field)
    {
      label: text_of(label_without_hint(field)) || field['aria-label'].presence,
      hint: first_text(
        *described_by.reject { |node| error_node?(node) },
        label_node(field)&.at_css(CHOICE_HINT_SELECTOR),
        nearby(field, '.usa-hint'),
      ),
      error: first_text(
        *described_by.select { |node| error_node?(node) },
        nearby(field, ERROR_SELECTOR),
      ),
      group: group_of(field, type),
      mask: mask_of(field, type),
      input_mode: field['inputmode'],
      pattern: field['pattern'],
      autocomplete: field['autocomplete'],
      max_length: field['maxlength']&.to_i,
      required: field.key?('required') || field['aria-required'] == 'true',
      options: options_of(field),
      lookup: lookup_of(field),
    }.compact
  end

  def first_text(*nodes)
    nodes.lazy.filter_map { |node| text_of(node) }.first
  end

  def label_node(field)
    label = field['id'].present? && scope.at_css(%(label[for="#{field['id']}"]))
    label.presence || field.ancestors('label').first || referenced(field, 'aria-labelledby').first
  end

  def label_without_hint(field)
    label = label_node(field)&.dup
    label&.css("#{CHOICE_HINT_SELECTOR}, .usa-hint, .usa-error-message")&.each(&:remove)
    label
  end

  def described_by(field)
    referenced(field, 'aria-describedby')
  end

  def referenced(field, attribute)
    field[attribute].to_s.split.filter_map { |id| scope.at_css(%([id="#{id}"])) }
  end

  def error_node?(node)
    node['class'].to_s.include?('usa-error-message')
  end

  # A hint or an error that markup puts beside a field without naming it
  def nearby(field, selector)
    wrapper = field.ancestors.take_while do |node|
      node.element? && node.name != 'form' &&
        node.css(FIELD_SELECTOR).reject { |other| hidden?(other) }.one?
    end.last
    wrapper&.at_css(selector)
  end

  def hidden?(field)
    field['type'] == 'hidden'
  end

  def group_of(field, type)
    return if !%w[radio checkbox].include?(type)
    text_of(field.ancestors('fieldset').first&.at_css('legend'))
  end

  def mask_of(field, type)
    return 'date' if type == 'date'
    return 'code' if field['autocomplete'] == 'one-time-code'
    return if !%w[text number password tel].include?(type)

    MASKS.find { |_mask, pattern| field['name'].match?(pattern) }&.first ||
      ('phone' if type == 'tel')
  end

  # A field whose choices come from a search the server runs
  def lookup_of(field)
    return if field['data-lookup-path'].blank?
    { path: field['data-lookup-path'], param: field['data-lookup-param'] }
  end

  def options_of(field)
    return if field.name != 'select'
    field.css('option').map { |option| { value: option['value'].to_s, label: text_of(option) } }
  end

  def submits(form)
    buttons = form.css(SUBMIT_SELECTOR)
    primary = buttons.find do |button|
      !button['class'].to_s.match?(Regexp.union(SECONDARY_BUTTON, DANGER_BUTTON))
    end || buttons.find { |button| !button['class'].to_s.match?(DANGER_BUTTON) }

    buttons.map do |button|
      {
        label: text_of(button) || button['value'].presence,
        name: button['name'],
        value: button['name'] && button['value'].to_s,
        primary: button.equal?(primary),
      }.compact
    end
  end

  def step
    steps = scope.css('lg-step-indicator .step-indicator__step')
    current = steps.index { |node| node['class'].to_s.include?('step-indicator__step--current') }
    return if current.nil?

    {
      current: current + 1,
      total: steps.size,
      label: text_of(steps[current].at_css('.step-indicator__step-title')),
    }
  end

  def body
    blocks = scope.css(BODY_SELECTOR).filter_map do |node|
      next if node.matches?(BODY_EXCLUDED) || nested_in_body_block?(node)
      body_block(node)
    end
    blocks << { type: 'text', text: I18n.t('account.login.piv_cac_on_website') } if piv_cac_offered?
    blocks
  end

  # The website's sign-in page offers a government employee ID, which an app
  # does not: it says where to go instead
  def piv_cac_offered?
    screen == 'sign_in' && scope.css('a[href]').any? do |link|
      link['href'].match?(NOT_OFFERED_PATH)
    end
  end

  def nested_in_body_block?(node)
    node.ancestors.any? do |ancestor|
      ancestor.element? && ancestor.matches?("#{BODY_SELECTOR}, #{BODY_EXCLUDED}")
    end
  end

  def body_block(node)
    return personal_key_block(node) if node.matches?('.personal-key-block')
    return barcode_block(node) if node.matches?('[role="figure"]')

    case node.name
    when 'h2', 'h3'
      text_block('heading', node)
    when 'ul', 'ol'
      items = node.css('> li').filter_map { |item| text_of(item) }
      { type: 'list', items: } if items.any?
    when 'dl'
      facts = node.css('dt').filter_map do |term|
        value = term.next_element
        { label: text_of(term), value: text_of(value) } if value&.name == 'dd'
      end
      { type: 'facts', facts: } if facts.any?
    when 'code'
      text_block('code', node)
    else
      node.at_css(FIELD_SELECTOR) ? nil : text_block('text', node)
    end
  end

  def personal_key_block(node)
    words = node.css('.personal-key-block__code').filter_map { |word| text_of(word) }
    { type: 'code', text: words.join('-') } if words.any?
  end

  # The number the page draws as a Code 128 barcode, for an app to draw itself
  def barcode_block(node)
    text = text_of(node)
    value = text.to_s.gsub(/\D/, '')
    { type: 'barcode', format: 'code128', value:, text: } if value.present?
  end

  def text_block(type, node)
    text = text_of(node)
    { type:, text: } if text
  end

  def links
    link_nodes.filter_map do |link|
      href = link['href'].to_s
      text = text_of(link)
      next if text.nil? || href.start_with?('#') || href.blank?
      next if href.match?(NOT_OFFERED_PATH)

      { text:, label: accessible_name(link, text), href:, external: external?(href) }.compact
    end.uniq { |link| link.values_at(:href, :text, :label) } + extra_links
  end

  # The page's own links, then those of the navigation beside an account
  # page, which is outside the main content
  def link_nodes
    own = scope.css('a[href]').to_a
    return own if scope.name != 'main'
    own + (document.css('nav a[href]').to_a - own)
  end

  # What a screen reader is given in place of a link's visible words, where
  # the page hides those from it because they do not say what the link is for
  # on their own: one of several that all read "Manage", for one
  def accessible_name(node, text)
    replaced = node.at_css('[aria-hidden="true"]')
    return if replaced.nil? && node['aria-label'].blank?

    spoken = node.dup
    spoken.css('[aria-hidden="true"]').each(&:remove)
    name = node['aria-label'].presence || spoken.text.squish.presence
    name if name != text
  end

  def field_value(field)
    case field.name
    when 'select'
      (field.at_css('option[selected]') || field.at_css('option'))&.[]('value').to_s
    when 'textarea'
      field.text
    else
      field['value'].to_s
    end
  end

  def webauthn_assertion
    data = webauthn_verification_data
    return if data[:user_challenge].blank?
    button = scope.at_css('lg-webauthn-verify-button')

    {
      kind: 'get',
      rp_id: host,
      challenge: base64url(data[:user_challenge].pack('C*')),
      allow: Array(data[:credentials]).map do |credential|
        base64url(Base64.decode64(credential['id'].to_s))
      end,
      user_verification: 'discouraged',
      timeout: WEBAUTHN_TIMEOUT,
      form: form_index(button),
      encoding: 'base64',
      fields: {
        credential_id: 'credential_id',
        authenticator_data: 'authenticator_data',
        client_data_json: 'client_data_json',
        signature: 'signature',
      },
    }
  end

  def webauthn_registration
    form = scope.at_css('#webauthn-form')
    return if form.nil?

    value = ->(name) { form.at_css(%(input[name="#{name}"]))&.[]('value').to_s }
    challenge = parse_json(value.call('user_challenge'))
    return if !challenge.is_a?(Array)

    {
      kind: 'create',
      rp_id: host,
      challenge: base64url(challenge.pack('C*')),
      user: {
        id: base64url([value.call('user_id').to_i].pack('Q<')),
        name: value.call('user_email'),
      },
      exclude: value.call('exclude_credentials').split(',').map do |id|
        base64url(Base64.decode64(id))
      end,
      platform: value.call('platform_authenticator') == 'true',
      algorithms: WEBAUTHN_ALGORITHMS,
      user_verification: 'discouraged',
      timeout: WEBAUTHN_TIMEOUT,
      form: form_index(form),
      encoding: 'base64',
      fields: {
        credential_id: 'webauthn_id',
        attestation_object: 'attestation_object',
        client_data_json: 'client_data_json',
        authenticator_data_flags: 'authenticator_data_value',
        transports: 'transports',
      },
    }
  end

  def form_index(node)
    form = node.name == 'form' ? node : node.ancestors('form').first
    scope.css('form').index(form)
  end

  def base64url(bytes)
    Base64.urlsafe_encode64(bytes, padding: false)
  end

  def external?(href)
    return false if href.start_with?('/') && !href.start_with?('//')
    return true if !href.match?(%r{\Ahttps?://})
    URI.parse(href).host != host
  rescue URI::InvalidURIError
    true
  end

  def data
    {
      **webauthn_verification_data,
      totp_secret: text_of(scope.at_css('#qr-code')),
      backup_codes: backup_codes.presence,
      authenticators: authenticators.presence,
      **extra_data,
    }.compact
  end

  def backup_codes
    return if screen != 'backup_codes'
    scope.css('code').filter_map { |node| text_of(node) }
  end

  def webauthn_verification_data
    button = scope.at_css('lg-webauthn-verify-button')
    return {} if button.nil?

    {
      user_challenge: parse_json(button['data-user-challenge']),
      credentials: parse_json(button['data-credentials']),
    }
  end

  def authenticators
    scope.css('lg-manageable-authenticator').map do |node|
      { id: node['unique-id'], name: node['configuration-name'], remove: node['api-url'] }
    end
  end

  def parse_json(value)
    JSON.parse(value.to_s)
  rescue JSON::ParserError
    nil
  end
end
