# frozen_string_literal: true

# Atomic counters in Rails.cache (Redis in production) shared by
# OtpAttemptLimiter and OtpSendLimiter.
#
# Both operations are single atomic Redis commands, so parallel requests
# cannot race past them (unlike "read a timestamp, then write it later").
module OtpRateCounter
  class StoreUnavailable < StandardError; end

  module_function

  # Adds 1 to key and returns the new value. The key expires `ttl` seconds
  # after it was first created (fixed window): SET NX EX creates it with its
  # TTL, INCRBY keeps that TTL.
  def increment(key, ttl)
    Rails.cache.write(key, 0, expires_in: ttl, unless_exist: true, raw: true)
    count = Rails.cache.increment(key)
    # Fail closed: an unreadable counter must not mean "unlimited".
    raise StoreUnavailable, "rate counter unavailable: #{key}" if count.nil?

    count
  end

  # Returns true for exactly one caller until the key expires (SET NX EX).
  def claim(key, ttl)
    Rails.cache.write(key, 1, expires_in: ttl, unless_exist: true, raw: true)
  end

  def delete(key)
    Rails.cache.delete(key)
  end
end
