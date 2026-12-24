<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Storage;

use InvalidArgumentException;
use RuntimeException;

/**
 * Cross-OS virtual path validator and root-directory jail preventing traversal,
 * symlink/junction escapes, Windows device/ADS abuse, and accidental secret exposure.
 */
final class PathConfinement
{
    private const string SHARE_ID_PATTERN = '/^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$/';
    private const string RESERVED_WIN_NAME_PATTERN = '/^(?:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\..*)?$/i';
    private const string SENSITIVE_SEGMENT_PATTERN = '/^(?:\.git|\.env(?:\..+)?|id_rsa|id_ed25519|.*\.(?:pem|key|p12|jks|keystore))$/i';

    public static function validateShareId(string $shareId): string
    {
        if (!preg_match(self::SHARE_ID_PATTERN, $shareId)) {
            throw new InvalidArgumentException('Invalid share ID.');
        }

        return $shareId;
    }

    /**
     * Normalize a caller-supplied virtual POSIX path into a clean relative slash-separated path
     * ("" represents the share root). Rejects unsafe segments across Linux and Windows.
     */
    public static function normalizeVirtualPath(string $virtualPath, bool $denySensitiveFiles = true): string
    {
        if (str_contains($virtualPath, "\0") || preg_match('/[\x01-\x1F\x7F]/', $virtualPath) === 1) {
            throw new InvalidArgumentException('Virtual path contains disallowed control characters.');
        }

        if (str_starts_with($virtualPath, '//') || str_starts_with($virtualPath, '\\\\')) {
            throw new InvalidArgumentException('UNC paths are not allowed.');
        }

        if (preg_match('/^[a-zA-Z]:/', $virtualPath) === 1) {
            throw new InvalidArgumentException('Drive-qualified paths are not allowed.');
        }

        $replaced = str_replace('\\', '/', $virtualPath);
        $trimmed = trim($replaced, '/');
        if ($trimmed === '') {
            return '';
        }

        $segments = explode('/', $trimmed);
        $clean = [];
        foreach ($segments as $segment) {
            if ($segment === '' || $segment === '.' || $segment === '..') {
                throw new InvalidArgumentException('Virtual path contains disallowed relative segment.');
            }
            if (str_contains($segment, ':')) {
                throw new InvalidArgumentException('Virtual path contains disallowed colon/ADS delimiter.');
            }
            if (str_ends_with($segment, '.') || str_ends_with($segment, ' ')) {
                throw new InvalidArgumentException('Virtual path segment must not end with a dot or space.');
            }
            if (preg_match(self::RESERVED_WIN_NAME_PATTERN, $segment) === 1) {
                throw new InvalidArgumentException('Virtual path uses a reserved Windows device name.');
            }
            if (strcasecmp($segment, JailedFilesystemStore::STAGING_DIR) === 0) {
                throw new InvalidArgumentException('Access to internal staging directory is denied.');
            }
            if ($denySensitiveFiles && preg_match(self::SENSITIVE_SEGMENT_PATTERN, $segment) === 1) {
                throw new InvalidArgumentException('Access to sensitive file or directory is denied.');
            }
            $clean[] = $segment;
        }

        return implode('/', $clean);
    }

    /**
     * Resolve a normalized virtual path strictly within $rootDir, rejecting symlinks/junctions
     * along any existing path component.
     */
    public static function resolveWithinRoot(
        string $rootDir,
        string $virtualPath,
        bool $mustExist = false,
        bool $denySensitiveFiles = true,
    ): string {
        $canonicalRoot = realpath($rootDir);
        if ($canonicalRoot === false || !is_dir($canonicalRoot)) {
            throw new RuntimeException('Storage share root directory is unavailable.');
        }

        $normalized = self::normalizeVirtualPath($virtualPath, $denySensitiveFiles);
        if ($normalized === '') {
            return $canonicalRoot;
        }

        $current = $canonicalRoot;
        $segments = explode('/', $normalized);
        $count = count($segments);

        foreach ($segments as $idx => $segment) {
            $next = $current . DIRECTORY_SEPARATOR . $segment;
            $isLast = $idx === $count - 1;

            if (is_link($next)) {
                throw new RuntimeException('Symlink traversal inside storage share is denied.');
            }

            if (file_exists($next)) {
                $realNext = realpath($next);
                if ($realNext === false || !self::isWithinPrefix($realNext, $canonicalRoot)) {
                    throw new RuntimeException('Resolved path escapes storage share root.');
                }
                $current = $realNext;
            } else {
                if ($mustExist) {
                    throw new RuntimeException('Storage path does not exist.');
                }
                if (!$isLast) {
                    $current = $next;
                } else {
                    $current = $next;
                }
            }
        }

        if (!self::isWithinPrefix($current, $canonicalRoot)) {
            throw new RuntimeException('Target path escapes storage share root.');
        }

        return $current;
    }

    private static function isWithinPrefix(string $candidate, string $root): bool
    {
        $normRoot = rtrim($root, "\\/") . DIRECTORY_SEPARATOR;
        if (PHP_OS_FAMILY === 'Windows') {
            return strcasecmp($candidate, $root) === 0
                || strncasecmp($candidate, $normRoot, strlen($normRoot)) === 0;
        }

        return $candidate === $root || str_starts_with($candidate, $normRoot);
    }
}
