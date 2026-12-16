# Stands in for a native app that knows no page in advance: it asks for a
# page's description, fills the form it is given by what each field says about
# itself, and follows wherever the server sends it.
module NativeAppClientHelper
  APP_HEADERS = { 'X-Login-App' => '1' }.freeze

  attr_reader :app_attestation_result

  def app_page
    response.parsed_body
  end

  def app_open(path)
    get path, headers: APP_HEADERS
    app_follow
  end

  def app_follow
    10.times do
      break if !response.redirect?
      get response.location, headers: APP_HEADERS
    end
    expect(response.media_type).to eq('application/json'), -> { response.body.first(400) }
    app_pages_seen[app_page['path']] = app_page_problems(app_page)
    app_page
  end

  # Every page this client was shown, with what would stop a native app
  # drawing it from its description, or nil.
  def app_pages_seen
    @app_pages_seen ||= {}
  end

  def app_page_problems(page)
    found = []
    found << 'script' if page['script']
    fields = page['forms'].flat_map { |form| form['fields'] }
    unknown = fields.map { |field| field['type'] }.uniq - NativeAppPage::FIELD_TYPES
    found << "field type #{unknown.join(', ')}" if unknown.any?
    found << 'form without a button' if page['forms'].any? { |form| form['submits'].empty? }
    found << 'signed in with no way to sign out' if app_signed_in_without_sign_out?(page)
    found << 'account page with no way to the sign-in methods' if app_account_cut_off?(page)
    found.join('; ').presence
  end

  def app_signed_in_without_sign_out?(page)
    page['data']['email'].present? && page['forms'].none? do |form|
      form['id'] == 'sign_out' && form['method'] == 'delete'
    end
  end

  def app_account_cut_off?(page)
    return false if page['screen'] != 'account'
    hrefs = page['links'].map { |link| link['href'].sub(%r{\Ahttps?://[^/]+}, '') }
    !hrefs.include?('/account/two_factor_authentication') || !hrefs.include?('/account/delete')
  end

  def app_form(containing: nil, action: nil, button: nil)
    app_page['forms'].find do |form|
      next form['action'].split('?').first == action if action
      next form['submits'].any? { |submit| submit['label'] == button } if button
      next true if containing.nil?
      form['fields'].any? { |field| app_field_matches?(field, containing) }
    end
  end

  def app_field_matches?(field, matcher)
    return false if field['type'] == 'hidden'
    case matcher
    when Hash then matcher.all? { |key, value| field[key.to_s] == value }
    else field['label'].to_s.include?(matcher)
    end
  end

  # @param [Hash] answers Field matcher (a label, or attributes such as { mask: 'ssn' }) => value.
  #   For a checkbox or radio the value is true, or the choice's own value.
  def app_submit(form, answers = {}, button: nil, headers: {})
    params = []
    unanswered = answers.keys
    form['fields'].each do |field|
      matcher = answers.keys.find { |candidate| app_field_matches?(field, candidate) }
      unanswered.delete(matcher)
      value = app_field_value(field, matcher, answers[matcher])
      params << [field['name'], value] if !value.nil?
    end
    expect(unanswered).to be_empty, -> { "no field for #{unanswered}: #{form['fields']}" }

    submit = form['submits'].find do |candidate|
      button ? candidate['label'] == button : candidate['primary']
    end
    params << [submit['name'], submit['value']] if submit&.dig('name')

    body = URI.encode_www_form(params.reject { |pair| pair.first == '_method' })
    if headers.respond_to?(:call)
      headers = headers.call(
        form['method'].upcase, form['action'],
        body
      )
    end
    process(
      form['method'].to_sym,
      form['action'],
      params: body,
      headers: APP_HEADERS.merge('Content-Type' => 'application/x-www-form-urlencoded', **headers),
    )
    @app_attestation_result = response.headers['X-Login-App-Attestation-Result']
    app_follow
  end

  def app_field_value(field, matcher, answer)
    if %w[checkbox radio].include?(field['type'])
      return field['value'] if matcher && (answer == true || answer == field['value'])
      return field['value'] if matcher.nil? && field['checked']
      nil
    elsif matcher
      answer
    else
      field['value']
    end
  end

  def app_screens_until(screen, limit: 12)
    screens = [app_page['screen']]
    limit.times do
      break if app_page['screen'] == screen
      yield app_page
      screens << app_page['screen']
    end
    screens
  end

  def app_link(text)
    app_page['links'].find { |link| link['text'].include?(text) }
  end

  def app_body_text
    app_page['body'].flat_map { |block| [block['text'], *block['items']] }.compact.join("\n")
  end
end
