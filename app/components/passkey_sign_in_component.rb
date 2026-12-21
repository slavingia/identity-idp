# frozen_string_literal: true

# Renders the controls for signing in with a passkey (face or touch unlock) from the sign-in page.
# The button stays hidden unless the browser supports WebAuthn, so that users without JavaScript or
# on unsupported browsers see the sign-in page unchanged.
class PasskeySignInComponent < BaseComponent
  attr_reader :user_challenge, :button_options, :tag_options

  def initialize(user_challenge:, button_options: {}, **tag_options)
    @user_challenge = user_challenge
    @button_options = button_options
    @tag_options = tag_options
  end
end
