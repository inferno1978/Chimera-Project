"""
chimera/modules/telemt_constants.py
───────────────────────────────────────────────────────────────────────────────
Константы telemt-стека (префикс TELEMT_* — не конфликтует с AWGS_*/CHAIN_*).

Маркеры апстрим-синка (единая точка правды для
chimera/scripts/upstream_telemt_sync.py и его тестов/крона):

  TELEMT_MTPROXYL_SYNCED_TAG — последний перенесённый тег
      github.com/Liafanx/MTProxyL. Порты: эксперт-каталог, DC-watchdog,
      шейпинг, блок-лист, движок, Zapret2-механика (lib/nft.sh, zapret2.md).
      Порт «одним заходом» 02.12.2026 — с тега v1.8.9. Волна v1.8.10–v1.8.12
      (Zapret2 v3-фиксы: conntrack-modprobe при старте, iOS bypass,
      other_fragment, port-specific invalid-drop, Lua-транзакционность,
      V3_RULES_REV) перенесена 03.12.2026 в telemt_zapret2.py; Docker-bridge
      апстрима в хост-режиме Химеры неприменим.

  TELEMT_MEKO_SYNCED_TAG — последний перенесённый тег
      github.com/Mekotofeuka/MTPROTO_FIX_By_MEKO. Порты: PQ/SNI-чекер
      (proxy_checker.py), GEOIP-обход (data/rules.sh), Caddy PQ-заглушка
      (proxys/caddy_pq.sh), Zapret2 v4-профили (data/zapret2_fix.sh),
      SYN-лимитер-пресеты (ранее). Порт 02.12.2026 — с тега v2.2.

Правило маркеров: бамп ONLY после фактического переноса изменений в
chimera/modules/telemt_*.py (порты НЕ-нативные: git-merge апстрима
невозможен, переносит человек/агент по отчёту синк-скрипта).
───────────────────────────────────────────────────────────────────────────────
"""

TELEMT_MTPROXYL_SYNCED_TAG = "v1.8.12"
TELEMT_MEKO_SYNCED_TAG = "v2.2"
