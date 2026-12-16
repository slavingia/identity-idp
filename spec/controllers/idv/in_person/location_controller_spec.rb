require 'rails_helper'

RSpec.describe Idv::InPerson::LocationController do
  let(:user) { create(:user) }
  let(:enabled) { true }
  let(:app_request) { true }

  before do
    allow(IdentityConfig.store).to receive_messages(
      in_person_proofing_enabled: true,
      native_app_page_json_enabled: true,
      native_app_document_step_enabled: enabled,
    )
    stub_sign_in(user)
    stub_analytics
    request.headers['X-Login-App'] = '1' if app_request
  end

  describe '#show' do
    render_views

    it 'describes the search and the choice, and puts the session on the in-person path' do
      get :show

      page = response.parsed_body
      field = page['forms'].first['fields'].find { |candidate| candidate['type'] == 'lookup' }
      expect(page['screen']).to eq('idv_in_person_location')
      expect(page['forms'].first).to include('action' => '/verify/in_person/location')
      expect(field['lookup']).to eq(
        'path' => '/verify/in_person/location/search', 'param' => 'address',
      )
      expect(controller.idv_session.skip_doc_auth_from_how_to_verify).to eq(true)
      expect(controller.idv_session.flow_path).to eq('standard')
    end

    context 'for a browser' do
      let(:app_request) { false }

      it 'is not found' do
        get :show

        expect(response).to have_http_status(:not_found)
      end
    end

    context 'when the document step is not turned on for apps' do
      let(:enabled) { false }

      it 'is not found' do
        get :show

        expect(response).to have_http_status(:not_found)
      end
    end
  end

  describe '#search' do
    it 'answers with choices made from the post offices found' do
      post :search, params: { address: '1 Main St, Helena, MT 59601-1234' }

      result = response.parsed_body['results'].first
      expect(result).to include('label' => be_present, 'hint' => be_present)
      expect(JSON.parse(result['value']).keys).to contain_exactly(
        *described_class::LOCATION_KEYS,
      )
      expect(@analytics).to have_logged_event(
        'IdV: in person proofing location search submitted', success: true, result_total: 10
      )
    end

    it 'says what an address looks like when it cannot tell the parts apart' do
      post :search, params: { address: 'somewhere in Montana' }

      expect(response.parsed_body).to eq(
        'results' => [],
        'message' => t('in_person_proofing.body.location.po_search.one_line_hint'),
      )
    end

    it 'refuses characters the post office search does not take' do
      post :search, params: { address: '1 Main St <b>, Helena, MT 59601' }

      expect(response).to have_http_status(:unprocessable_content)
    end
  end

  describe '#update' do
    it 'keeps the chosen post office and goes on to the ID' do
      put :update, params: {
        usps_location: { name: 'HELENA', street_address: '1 Main St', other: 'x' }.to_json,
      }

      expect(response).to redirect_to(idv_in_person_url)
      expect(user.establishing_in_person_enrollment.selected_location_details).to eq(
        'name' => 'HELENA', 'street_address' => '1 Main St',
      )
    end

    it 'comes back to the search when nothing was chosen from it' do
      put :update, params: { usps_location: '1 Main St' }

      expect(response).to redirect_to(idv_in_person_location_url)
      expect(user.establishing_in_person_enrollment).to be_nil
    end
  end
end
