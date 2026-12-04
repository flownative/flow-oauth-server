<?php

declare(strict_types=1);

namespace Flownative\OAuth2\Server\Client;

/**
 * The name a client gives itself is shown to the person asked for consent,
 * so it is kept to one line and refused if it holds characters that are
 * invisible or reorder the text around them, such as bidi overrides.
 */
final class ClientNames
{
    // Room for a product name with an edition or a host, not for a sentence.
    public const int MAXIMUM_LENGTH = 80;

    /**
     * True for control, format and line or paragraph separator characters, and for bytes that are no UTF-8.
     */
    public static function containsHiddenCharacters(string $name): bool
    {
        return !mb_check_encoding($name, 'UTF-8') || preg_match('/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u', $name) === 1;
    }

    /**
     * @return string|null the trimmed name cut to the maximum length, null if none is given
     */
    public static function shortened(mixed $name): ?string
    {
        if (!is_string($name) || trim($name) === '') {
            return null;
        }
        return rtrim(mb_substr(trim($name), 0, self::MAXIMUM_LENGTH));
    }
}
