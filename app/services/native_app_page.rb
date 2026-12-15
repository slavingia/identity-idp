# frozen_string_literal: true

# Describes a rendered page as data for a native app: the heading, the alert,
# the errors and the forms with every field the HTML form has, so that the app
# posts exactly what a browser would without reading markup itself.
class NativeAppPage
  VERSION = 1

  SCREENS = {
    'accounts' => 'account',
    'accounts/two_factor_authentication' => 'methods',
    'banned_user' => 'blocked',
    'sign_in_security_check_failed' => 'blocked',
    'sign_up/completions' => 'completed',
    'sign_up/emails' => 'verify_email',
    'sign_up/passwords' => 'enter_password',
    'sign_up/registrations' => 'enter_email',
    'two_factor_authentication/backup_code_verification' => 'backup_code',
    'two_factor_authentication/options' => 'options',
    'two_factor_authentication/otp_verification' => 'sms',
    'two_factor_authentication/totp_verification' => 'totp',
    'two_factor_authentication/webauthn_verification' => 'webauthn',
    'users/backup_code_setup' => 'backup_codes',
    'users/second_mfa_reminder' => 'second_method',
    'users/sessions' => 'sign_in',
    'users/totp_setup' => 'totp_setup',
    'users/two_factor_authentication_setup' => 'methods_setup',
    'users/webauthn_setup' => 'webauthn_setup',
  }.freeze
  OTHER_SCREEN = 'other'

  FIELD_SELECTOR = 'input[name], select[name], textarea[name]'
  ALERT_SELECTOR = '[role="alert"], .usa-alert'
  ERROR_SELECTOR = '.usa-error-message'

  def initialize(html:, controller_path:, path:, csrf_token:)
    @html = html
    @controller_path = controller_path
    @path = path
    @csrf_token = csrf_token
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
      forms: scope.css('form').map { |form| form_data(form) },
      data:,
    }
  end

  def screen
    SCREENS.fetch(controller_path, OTHER_SCREEN)
  end

  private

  attr_reader :html, :controller_path, :path, :csrf_token

  def document
    @document ||= Nokogiri::HTML5(html)
  end

  def scope
    @scope ||= document.at_css('main') || document
  end

  def text_of(node)
    node&.text&.squish.presence
  end

  def form_data(form)
    fields = form.css(FIELD_SELECTOR).map { |field| field_data(field) }
    method_override = fields.find { |field| field[:name] == '_method' }

    {
      id: form['id'].to_s,
      action: form['action'].to_s,
      method: (method_override&.dig(:value) || form['method'] || 'get').downcase,
      fields:,
    }
  end

  def field_data(field)
    {
      name: field['name'],
      type: field.name == 'input' ? (field['type'] || 'text') : field.name,
      value: field_value(field),
      checked: field.key?('checked'),
    }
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

  def data
    {
      **webauthn_verification_data,
      totp_secret: text_of(scope.at_css('#qr-code')),
      backup_codes: backup_codes.presence,
      authenticators: authenticators.presence,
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
