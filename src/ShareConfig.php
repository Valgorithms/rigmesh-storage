<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Storage;

use Valgorithms\Rigmesh\Protocol\Enum\StorageShareMode;

final readonly class ShareConfig
{
    public function __construct(
        public string $shareId,
        public string $rootPath,
        public string $displayName,
        public StorageShareMode $mode = StorageShareMode::ReadOnly,
        public int $quotaBytes = 0,
        public bool $denySensitiveFiles = true,
    ) {
        PathConfinement::validateShareId($shareId);
    }
}
