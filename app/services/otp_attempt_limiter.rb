# frozen_string_literal: true

# Limits how many times a one-time code can be guessed for a single account.
#
# Proxy-level per-IP rate limits do not stop an attacker who spreads guesses
# over many IPs against ONE account, so the counter here is keyed by user,
# not by IP. Every attempt is counted *before* the code is compared, so a
# burst of parallel requests cannot slip extra guesses past the limit.
#
# Two fixed windows are enforced:
#   * otp_max_attempts       failures per otp_attempts_window seconds (default 5 / 15 min)
#   * otp_daily_max_attempts failures per 24 hours                    (default 20 / day)
# When either limit is reached the current code is invalidated, so the user
# must request a new one once the window has passed.
#
# The same counter is shared by every endpoint that checks the same code
# (login, password reset, email/phone change, account deletion), so an
# attacker cannot get a fresh set of guesses by switching endpoints.
class OtpAttemptLimiter
  class TooManyAttempts < StandardError; end

  DAY = 24 * 60 * 60

  # channel: 'email' (user.code), 'phone' (user.phone_code) or
  #          'phone_verify' (Phone#code; pass expire_code:)
  def initialize(user, channel, expire_code: nil)
    @user = user
    @channel = channel
    @expire_code = expire_code || default_expire_code
  end

  # Yields to the block that compares the code. Returns the block's result.
  # Raises TooManyAttempts when the limit has been reached.
  def attempt
    counts = windows.map { |window| OtpRateCounter.increment(key(window), window[:period]) }

    if exceeded?(counts, offset: 0)
      @expire_code.call
      raise TooManyAttempts
    end

    verified = yield

    if verified
      reset!
    elsif exceeded?(counts, offset: 1)
      # That was the last allowed guess: burn the code now.
      @expire_code.call
    end

    verified
  end

  def reset!
    windows.each { |window| OtpRateCounter.delete(key(window)) }
  end

  private

  def windows
    [
      { name: 'short', period: Barong::App.config.otp_attempts_window,
        max: Barong::App.config.otp_max_attempts },
      { name: 'daily', period: DAY,
        max: Barong::App.config.otp_daily_max_attempts }
    ]
  end

  def key(window)
    "otp_attempts:#{@channel}:#{@user.id}:#{window[:name]}"
  end

  # offset 0: this attempt is already over the limit.
  # offset 1: this attempt used up the last allowed guess.
  def exceeded?(counts, offset:)
    windows.zip(counts).any? { |window, count| count + offset > window[:max] }
  end

  def default_expire_code
    attribute = case @channel
                when 'email' then :code_expiry_date
                when 'phone' then :phone_code_expiry_date
                else raise ArgumentError, "expire_code: is required for channel #{@channel}"
                end

    lambda do
      # Fresh record so unsaved in-request changes (e.g. a temporary phone_number) aren't persisted.
      record = User.find(@user.id)
      record.public_send("#{attribute}=", 1.minute.ago)
      record.save(validate: false)
    end
  end
end
