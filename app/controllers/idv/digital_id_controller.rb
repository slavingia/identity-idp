# frozen_string_literal: true

module Idv
  # Lets a person who is verifying their identity present an ID from their
  # phone's wallet. Where the browser has the Digital Credentials API, the page
  # asks the wallet itself; the server writes the request and checks the
  # answer. The page also offers the native app, which asks the wallet on a
  # phone whose browser cannot, and then waits the way the page that waits for
  # photos taken on a phone does.
  class DigitalIdController < ApplicationController
    include RenderConditionConcern
    include Idv::AvailabilityConcern
    include IdvStepConcern
    include Idv::ReplaceCaptureSessionConcern
    include Idv::DigitalIdResultConcern

    REQUEST_SESSION_KEY = :digital_id_request
    PROTOCOLS = {
      'org-iso-mdoc' => 'org_iso_mdoc',
      'openid4vp-v1-signed' => 'openid4vp_dc_api',
    }.freeze

    check_or_render_not_found -> { IdentityConfig.store.digital_id_enabled }
    before_action :confirm_document_capture_session

    def show
      if document_capture_session.cancelled_at
        replace_document_capture_session(document_capture_session)
      end
      document_capture_session.request_wallet_id!
      document_capture_session.update!(requested_at: Time.zone.now)
      idv_session.flow_path = 'hybrid'
      analytics.idv_digital_id_visited(app_link: false)

      @web_formats = DigitalId::Config.web_formats
      return if !app_offered?
      @app_link = idv_digital_id_url('document-capture-session': document_capture_session.uuid)
      @qr_code = RQRCode::QRCode.new(@app_link).as_png(size: 240).to_data_url
    end

    # Writes a request for the page to pass to navigator.credentials.get
    def new
      formats = DigitalId::Config.web_formats
      return render json: { error: 'unavailable' }, status: :not_found if formats.empty?

      wallet_request = DigitalId::Request.generate
      session[REQUEST_SESSION_KEY] = wallet_request.to_session.merge(
        'uuid' => document_capture_session.uuid,
        'issued_at' => Time.zone.now.to_i,
      )
      analytics.idv_digital_id_requested(source: 'web', formats:)

      render json: {
        requests: wallet_request.digital_credential_requests(formats:, origin: request.base_url),
      }
    end

    def create
      failure = verify_and_store_digital_id(
        wallet_request: issued_request,
        origins: [request.base_url],
        format: PROTOCOLS[params[:protocol].to_s],
        response: wallet_response,
        source: 'web',
      )

      if failure
        render json: { verified: false, error: failure }, status: :unprocessable_content
      else
        render json: { verified: true }
      end
    end

    # Leaves this page for the choice of ID. Showing it put the session on the
    # path that waits for a phone, and the choice is only shown off that path,
    # so this puts it back and withdraws the link.
    def destroy
      session.delete(REQUEST_SESSION_KEY)
      replace_document_capture_session(document_capture_session)
      idv_session.flow_path = 'standard'
      analytics.idv_digital_id_left

      redirect_to idv_choose_id_type_url
    end

    private

    def app_offered?
      FeatureManagement.digital_id_in_app_enabled? && DigitalId::Config.app_formats.any?
    end

    def wallet_response
      data = params[:data]
      data.respond_to?(:to_unsafe_h) ? data.to_unsafe_h : data.to_s
    end

    def issued_request
      stored = session.delete(REQUEST_SESSION_KEY)
      return if stored.blank? || stored['uuid'] != document_capture_session.uuid
      return if stored['issued_at'].to_i < DigitalId::Request::VALID_FOR.ago.to_i
      DigitalId::Request.from_session(stored)
    end

    def document_capture_session
      return @document_capture_session if defined?(@document_capture_session)
      @document_capture_session = DocumentCaptureSession.find_by(
        uuid: idv_session.document_capture_session_uuid,
      )
    end

    def confirm_document_capture_session
      redirect_to idv_choose_id_type_url if document_capture_session.nil?
    end
  end
end
