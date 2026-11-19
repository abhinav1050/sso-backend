# frozen_string_literal: true

require 'active_support/security_utils'

module SmsHelper
  def verify_phone_user?(user:, code:)
    code_matches?(user.phone_code, code) && user.phone_code_expiry_date >= Time.now
  end

  def verify_email_user?(user:, code:)
    code_matches?(user.code, code) && user.code_expiry_date >= Time.now
  end

  private

  # Constant-time comparison; a missing stored code never matches.
  def code_matches?(expected, given)
    expected.present? && given.present? &&
      ActiveSupport::SecurityUtils.secure_compare(expected.to_s, given.to_s)
  end
end
