require 'rails_helper'

# Asks for every page of signing in, creating an account, second factors,
# the account and identity verification the way a native app does, and fails
# when one cannot be drawn from its description: a kind of field the
# description has no word for, a form with nothing to send it, or a page that
# says its own script does the work.
#
# A new step that a native app could not show is caught here. Either make the
# page describable, or add it to the list below with the reason, which is the
# list of what a native app cannot draw today.
RSpec.describe 'pages a native app can draw' do
  include NativeAppClientHelper

  let(:controllers) { %r{\A(accounts|idv|sign_up|two_factor_authentication|users)(/|\z)} }
  # The phone's side of a hand-off from a computer is a browser by definition,
  # and so is the page that hands a browser to the native app. The app's own
  # endpoints answer in JSON of their own.
  let(:outside) do
    %r{\A(idv/hybrid_mobile|idv/in_person/public|idv/passport_chip\w*|idv/digital_id\w*)(/|\z)}
  end

  # A government employee ID is a certificate the browser presents to another
  # host, and photographing an ID in the browser is the page's own script.
  let(:not_describable) do
    {
      '/login/piv_cac' => 'script',
      '/login/piv_cac_error' => 'script',
      '/login/two_factor/piv_cac/error' => 'script',
      '/piv_cac' => 'script',
      '/piv_cac_error' => 'script',
      '/verify/socure/document_capture_errors' => 'script',
    }
  end

  # Pages that are only shown part of the way through something. The journey
  # spec judges the ones it passes through.
  let(:needs_a_journey) do
    %w[
      /account/reactivate/verify_password
      /account/reactivate/verify_personal_key
      /add/email/confirm
      /add/email/verify_email
      /backup_code_refreshed
      /backup_code_setup
      /login/piv_cac_recommended
      /login/present_piv_cac
      /login/two_factor/personal_key
      /login/two_factor/piv_cac
      /login/two_factor/piv_cac/present_piv_cac
      /login/two_factor/webauthn
      /manage/personal_key
      /otp/send
      /redirect/return_to_sp/account_verified_cta
      /rules_of_use
      /sign_up/cancel
      /sign_up/completed
      /sign_up/email/confirm
      /sign_up/enter_password
      /sign_up/select_email
      /sign_up/verify_email
      /sts/consent
      /sts/consent/cancel
      /user_authorization_confirmation
      /users/password/edit
      /users/two_factor_authentication
      /verify
      /verify/activated
      /verify/address
      /verify/agreement
      /verify/by_mail
      /verify/by_mail/enter_code
      /verify/by_mail/enter_code/rate_limited
      /verify/by_mail/letter_enqueued
      /verify/by_mail/request_letter
      /verify/by_mail/resend_letter
      /verify/by_mail/sp_follow_up
      /verify/by_mail/sp_follow_up/cancel
      /verify/by_mail/sp_follow_up/connect
      /verify/choose_id_type
      /verify/clear1/session
      /verify/clear1/session_update
      /verify/document_capture
      /verify/enter_dob_ssn
      /verify/enter_password
      /verify/how_to_verify
      /verify/hybrid_handoff
      /verify/in_person
      /verify/in_person/address
      /verify/in_person/choose_id_type
      /verify/in_person/direct
      /verify/in_person/passport
      /verify/in_person/ready_to_verify
      /verify/in_person/ssn
      /verify/in_person/state_id
      /verify/in_person/usps_locations
      /verify/in_person/verify_info
      /verify/incode/document_capture
      /verify/incode/document_capture_update
      /verify/link_sent
      /verify/link_sent/poll
      /verify/personal_key
      /verify/phone
      /verify/phone/errors/failure
      /verify/phone/errors/jobfail
      /verify/phone/errors/timeout
      /verify/phone/errors/warning
      /verify/phone_confirmation
      /verify/phone_required
      /verify/please_call
      /verify/proofing_agent/expired
      /verify/socure/document_capture
      /verify/socure/document_capture_update
      /verify/ssn
      /verify/verify_info
      /webauthn_setup_mismatch
    ]
  end

  let(:password) { 'salty pickles are great 123' }

  before do
    allow(IdentityConfig.store).to receive_messages(
      native_app_page_json_enabled: true,
      in_person_proofing_enabled: true,
      in_person_proofing_opt_in_enabled: true,
    )
    allow(Idv::InPersonConfig).to receive(:enabled_for_issuer?).and_return(true)
  end

  def pages
    Rails.application.routes.routes.filter_map do |route|
      controller = route.defaults[:controller].to_s
      next if !route.verb.include?('GET') || !controller.match?(controllers)
      next if controller.match?(outside) || route.required_parts.any?
      route.path.spec.to_s.sub('(.:format)', '').sub('(/:locale)', '').sub('/(:locale)', '/')
    end.uniq.sort
  end

  def sign_in(user)
    app_open('/')
    app_submit(
      app_form(containing: { type: 'password' }),
      { { type: 'email' } => user.email, { type: 'password' } => password },
    )
  end

  def enter_totp(user)
    code = ROTP::TOTP.new(
      user.auth_app_configurations.first.otp_secret_key,
      interval: IdentityConfig.store.totp_code_interval,
    ).now
    app_submit(app_form(containing: { mask: 'code' }), { { mask: 'code' } => code })
  end

  # Each state is a fresh session taken as far as its name says. A page is
  # judged in the first state that shows it.
  def states
    {
      'signed out' => -> {},
      'between the password and the second factor' => -> { sign_in(new_user) },
      'signed in' => -> do
        person = new_user
        sign_in(person)
        enter_totp(person)
      end,
    }
  end

  def new_user
    create(:user, :fully_registered, :with_authentication_app, password:)
  end

  def describe_page(path)
    get path, headers: NativeAppClientHelper::APP_HEADERS
    return if response.status != 200 || response.media_type != 'application/json'
    response.parsed_body if response.parsed_body['v']
  rescue ActionController::ParameterMissing, ActionController::BadRequest
    nil
  end

  def session_live?
    get '/api/internal/sessions'
    response.parsed_body['live'] == true
  end

  it 'can draw every page it can reach, apart from the ones listed' do
    described = {}
    unreached = pages

    states.each_value do |prepare|
      reset!
      prepare.call
      fully_signed_in = session_live?

      unreached.dup.each do |path|
        page = describe_page(path)
        if page
          described[path] = app_page_problems(page)
          unreached.delete(path)
        end
        next if !fully_signed_in || session_live?

        reset!
        prepare.call
      end
    end

    expect(described.compact).to eq(not_describable)
    expect(unreached - needs_a_journey).to be_empty, -> do
      "Not shown in any state here: #{unreached - needs_a_journey}. Reach it in the " \
        "journey spec and add it to the list."
    end
  end
end
