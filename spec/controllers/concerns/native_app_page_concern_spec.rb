require 'rails_helper'

RSpec.describe NativeAppPageConcern, type: :controller do
  controller ApplicationController do
    def index
      render html: '<main><h1>Hello</h1></main>'.html_safe
    end

    def show
      redirect_to root_url
    end
  end

  let(:enabled) { true }

  before do
    allow(IdentityConfig.store).to receive(:native_app_page_json_enabled).and_return(enabled)
  end

  context 'with the native app header' do
    before { request.headers['X-Login-App'] = '1' }

    it 'answers with a description of the page' do
      get :index

      expect(response.media_type).to eq('application/json')
      expect(response.parsed_body).to include(
        'v' => 1,
        'screen' => 'other',
        'path' => '/anonymous',
        'heading' => 'Hello',
        'csrf_token' => kind_of(String),
      )
    end

    it 'leaves redirects as they are' do
      get :show, params: { id: 1 }

      expect(response).to redirect_to(root_url)
    end

    context 'when disabled' do
      let(:enabled) { false }

      it 'answers with the page' do
        get :index

        expect(response.media_type).to eq('text/html')
        expect(response.body).to include('<h1>Hello</h1>')
      end
    end
  end

  context 'without the native app header' do
    it 'answers with the page' do
      get :index

      expect(response.media_type).to eq('text/html')
    end
  end
end
