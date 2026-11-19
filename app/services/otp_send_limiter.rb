# frozen_string_literal: true

# Limits how often one-time codes (and other verification emails) are sent.
#
# The older per-endpoint checks read a timestamp and write it later, so a
# burst of parallel requests all pass them. This limiter uses atomic Redis
# operations instead and adds caps that the old checks never had:
#
#   cooldown   one send per account+channel per otp_send_cooldown seconds
#   account    otp_send_max_per_hour / otp_send_max_per_day per account+channel
#   phone      same caps per destination phone number (SMS to numbers not yet
#              on the account, e.g. adding or changing a phone)
#   ip         otp_send_ip_max_per_hour across all accounts (SMS pumping /
#              email bombing from one source); 0 disables
#
# Any cap set to 0 is disabled.
class OtpSendLimiter
  class Cooldown < StandardError; end

  class TooMany < StandardError
    attr_reader :scope

    def initialize(scope)
      @scope = scope
      super("OTP send limit reached (#{scope})")
    end
  end

  HOUR = 60 * 60
  DAY = 24 * HOUR

  # channel: 'email' or 'phone' (SMS/voice to the account's phone),
  #          or 'phone_verify' (SMS to a number being added/changed).
  def initialize(user:, channel:, phone_number: nil, ip: nil)
    @user = user
    @channel = channel
    @phone_number = phone_number
    @ip = ip
  end

  # Raises Cooldown or TooMany when this send must not happen.
  def check!
    raise Cooldown unless OtpRateCounter.claim(cooldown_key, config.otp_send_cooldown)

    limits.each do |scope, key, ttl, max|
      next unless max.positive?
      raise TooMany, scope if OtpRateCounter.increment(key, ttl) > max
    end
  end

  # Lets the user request a new code right away (e.g. after a successful login).
  def self.clear_cooldown(user, channel)
    new(user: user, channel: channel).send(:clear_cooldown)
  end

  private

  def clear_cooldown
    OtpRateCounter.delete(cooldown_key)
  end

  def cooldown_key
    "otp_send:cooldown:#{@channel}:user:#{@user.id}"
  end

  def limits
    list = [
      [:account, "otp_send:#{@channel}:user:#{@user.id}:hour", HOUR, config.otp_send_max_per_hour],
      [:account, "otp_send:#{@channel}:user:#{@user.id}:day",  DAY,  config.otp_send_max_per_day]
    ]
    if @phone_number.present?
      list << [:phone, "otp_send:phone:#{@phone_number}:hour", HOUR, config.otp_send_max_per_hour]
      list << [:phone, "otp_send:phone:#{@phone_number}:day",  DAY,  config.otp_send_max_per_day]
    end
    list << [:ip, "otp_send:ip:#{@ip}:hour", HOUR, config.otp_send_ip_max_per_hour] if @ip.present?
    list
  end

  def config
    Barong::App.config
  end
end
