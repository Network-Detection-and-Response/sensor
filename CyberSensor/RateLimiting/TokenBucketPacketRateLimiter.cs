using CyberSensor.Abstractions;
using CyberSensor.Models;
using Microsoft.Extensions.Logging;

namespace CyberSensor.RateLimiting;

/// <summary>
/// Token Bucket ограничитель интенсивности пакетов (per-IP).
/// Пока не используется в DI — рабочий лимитер: <see cref="FastRateLimiter"/>.
/// Класс сохранён для будущей замены; сейчас всегда пропускает пакеты.
/// </summary>
public sealed class TokenBucketPacketRateLimiter : IPacketRateLimiter
{
    private readonly ILogger<TokenBucketPacketRateLimiter> _logger;
    private int _warned;

    public TokenBucketPacketRateLimiter(ILogger<TokenBucketPacketRateLimiter> logger)
    {
        _logger = logger;
    }

    public bool IsAllowed(in IpAddr sourceIp)
    {
        // Stub: production pipeline uses FastRateLimiter. Keep interface-compliant
        // so the solution builds; do not drop traffic if this type is ever resolved.
        if (Interlocked.Exchange(ref _warned, 1) == 0)
        {
            _logger.LogWarning(
                "TokenBucketPacketRateLimiter is a stub and always allows packets; use FastRateLimiter in DI.");
        }

        return true;
    }
}
