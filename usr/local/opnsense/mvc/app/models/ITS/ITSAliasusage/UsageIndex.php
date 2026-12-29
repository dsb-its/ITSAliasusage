<?php

/*******************************************************************************

          .::::                ':::'        
           ....                 ....        
    ,Oddk: ....    .OkddxOl     .....kddko  
   :...........  .;.........;   ...........'
  '...     ....  ....    ....   ....    ....
  .....   .....   ...'kk        ....    ....
  .....    ....     .....':d.   ....    ....
   ....   .....          .....  ....   .....
   ....   '....  .....   ....   ....   '... 
    ....:, ....   ....ll,...    ... .:;.... 
                                          
                                          
  '''''''''''''  ''''''''''''. .''''''''''''
  ,,,,,,,,,,,,,  ,,,,,,,,,,,,. .,,,,,,,,,,,,
  ,,,,,,,,,,,,,  ,,,,,,,,,,,,. .,,,,,,,,,,,,
  ,,,,,,,,,,,,,  ,,,,,,,,,,,,. .,,,,,,,,,,,,
  ,,,,,,,,,,,,,  ,,,,,,,,,,,,. .,,,,,,,,,,,,
  ,,,,,,,,,,,,,  ,,,,,,,,,,,,. .,,,,,,,,,,,,
      _    _        _ _                 _   
   __| |__| |__ ___(_) |_ ___  _ _  ___| |_ 
  / _` (_-< '_ \___| |  _(_-<_| ' \/ -_)  _|
  \__,_/__/_.__/   |_|\__/__(_)_||_\___|\__|
 
********************************************************************************

   dsb IT-Services GmbH
   
*******************************************************************************/

/*
 * Copyright (C) 2026 dsb IT-Services GmbH
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions are met:
 *
 * 1. Redistributions of source code must retain the above copyright notice,
 *    this list of conditions and the following disclaimer.
 *
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED ``AS IS'' AND ANY EXPRESS OR IMPLIED WARRANTIES,
 * INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY
 * AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE
 * AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY,
 * OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 * SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 * CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 * ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 */

namespace ITS\ITSAliasusage;

/**
 * Builds a reverse index "alias -> filter and NAT rules" from the configuration in one pass.
 * Read only, has no dependencies besides SimpleXML so it can be tested outside the GUI.
 *
 * Covered rule sets (legacy and MVC storage, whichever exists in the configuration):
 *   filter rules        filter/rule, OPNsense/Firewall/Filter/rules/rule
 *   port forward        nat/rule
 *   outbound NAT        nat/outbound/rule, OPNsense/Firewall/Filter/snatrules/rule
 *   one-to-one NAT      nat/onetoone, OPNsense/Firewall/Filter/onetoone/rule
 */
class UsageIndex
{
    /* alias types whose content is never a list of other aliases */
    const NO_NESTING = ['geoip', 'urltable', 'urljson', 'asn', 'authgroup', 'dynipv6host', 'internal', 'external', 'mac'];

    private $aliases = [];    /* name => info */
    private $direct = [];     /* alias => [rulekey => ref] */
    private $containers = []; /* child alias => [parent alias, ...] */
    private $aliasItems = []; /* alias => [content tokens] (static content, for address lookups) */
    private $ruleTokens = []; /* rulekey => ['rule' => info, 'tokens' => [[token, field], ...]] */
    private $ifDescr = [];    /* interface or group name => description */

    /* interfaces not (always) present in <interfaces> */
    const BUILTIN_INTERFACES = [
        'enc0' => 'IPsec',
        'openvpn' => 'OpenVPN',
        'wireguard' => 'WireGuard',
        'lo0' => 'Loopback',
    ];

    public function __construct(\SimpleXMLElement $cfg)
    {
        $this->loadInterfaces($cfg);
        $this->loadAliases($cfg);
        $this->loadFilterRules($cfg);
        $this->loadPortForwards($cfg);
        $this->loadOutboundNat($cfg);
        $this->loadOneToOneNat($cfg);
    }

    private function loadInterfaces(\SimpleXMLElement $cfg)
    {
        $this->ifDescr = self::BUILTIN_INTERFACES;
        if (isset($cfg->interfaces)) {
            foreach ($cfg->interfaces->children() as $name => $node) {
                $descr = trim((string)$node->descr);
                $this->ifDescr[$name] = $descr !== '' ? $descr : strtoupper($name);
            }
        }
        if (isset($cfg->ifgroups->ifgroupentry)) {
            foreach ($cfg->ifgroups->ifgroupentry as $group) {
                $name = (string)$group->ifname;
                $descr = trim((string)$group->descr);
                if ($name !== '' && !isset($this->ifDescr[$name])) {
                    $this->ifDescr[$name] = $descr !== '' ? $descr : $name;
                }
            }
        }
    }

    /**
     * "opt1" -> "opt1 (DMZ)", "lan,opt1" -> "lan (LAN), opt1 (DMZ)", keeps a "Floating: " prefix
     */
    public function interfaceLabel($value)
    {
        $value = (string)$value;
        $prefix = '';
        if (strpos($value, 'Floating') === 0) {
            $prefix = 'Floating';
            $value = ltrim(substr($value, strlen('Floating')), ': ');
            if ($value === '') {
                return $prefix;
            }
            $prefix .= ': ';
        }
        $labels = [];
        foreach (preg_split('/\s*,\s*/', $value, -1, PREG_SPLIT_NO_EMPTY) as $name) {
            $descr = $this->ifDescr[$name] ?? '';
            $labels[] = ($descr !== '' && strcasecmp($descr, $name) !== 0) ? $name . ' (' . $descr . ')' : $name;
        }
        return $prefix . implode(', ', $labels);
    }

    private static function tokens($value)
    {
        $result = [];
        foreach (preg_split('/[\s,]+/', trim((string)$value), -1, PREG_SPLIT_NO_EMPTY) as $tok) {
            $result[] = ltrim($tok, '!');
        }
        return $result;
    }

    /**
     * legacy rules mark "disabled" by presence (often empty), MVC models store 0/1
     */
    private static function isDisabled($node)
    {
        return isset($node->disabled) && (string)$node->disabled !== '0';
    }

    private static function isEnabled($node)
    {
        return (string)$node->enabled !== '0';
    }

    private static function mvcUrl($page, $descr, $iface)
    {
        if ($descr !== '') {
            return $page . '#search=' . rawurlencode($descr);
        } elseif ($iface !== '' && strpos($iface, ',') === false) {
            return $page . '#interface=' . rawurlencode($iface);
        }
        return $page;
    }

    private function loadAliases(\SimpleXMLElement $cfg)
    {
        if (!isset($cfg->OPNsense->Firewall->Alias->aliases->alias)) {
            return;
        }
        $contents = [];
        foreach ($cfg->OPNsense->Firewall->Alias->aliases->alias as $alias) {
            $name = (string)$alias->name;
            if ($name === '') {
                continue;
            }
            $type = (string)$alias->type;
            $this->aliases[$name] = [
                'uuid' => (string)$alias['uuid'],
                'name' => $name,
                'type' => $type,
                'enabled' => self::isEnabled($alias),
                'description' => (string)$alias->description,
            ];
            if (!in_array($type, self::NO_NESTING)) {
                $contents[$name] = self::tokens($alias->content);
                $this->aliasItems[$name] = $contents[$name];
            }
        }
        foreach ($contents as $parent => $items) {
            foreach (array_unique($items) as $child) {
                if (isset($this->aliases[$child]) && $child !== $parent) {
                    $this->containers[$child][] = $parent;
                }
            }
        }
    }

    /**
     * @param array $fields label => value(s); a value may be an array of nodes for fields stored in several places
     * @param array $rule rule information (key, group, section, id, interface, action, description, enabled, url)
     */
    private function addRef(array $fields, array $rule)
    {
        $rule['interface_label'] = $this->interfaceLabel($rule['interface']);
        foreach ($fields as $field => $values) {
            $tokens = [];
            foreach (is_array($values) ? $values : [$values] as $value) {
                $tokens = array_merge($tokens, self::tokens($value));
            }
            foreach (array_unique($tokens) as $tok) {
                if (!isset($this->ruleTokens[$rule['key']])) {
                    $this->ruleTokens[$rule['key']] = ['rule' => $rule, 'tokens' => []];
                }
                $this->ruleTokens[$rule['key']]['tokens'][] = [$tok, $field];
                if (!isset($this->aliases[$tok])) {
                    continue;
                }
                if (!isset($this->direct[$tok][$rule['key']])) {
                    $this->direct[$tok][$rule['key']] = $rule + ['fields' => [], 'via' => ''];
                }
                if (!in_array($field, $this->direct[$tok][$rule['key']]['fields'])) {
                    $this->direct[$tok][$rule['key']]['fields'][] = $field;
                }
            }
        }
    }

    private function loadFilterRules(\SimpleXMLElement $cfg)
    {
        if (isset($cfg->filter->rule)) {
            $idx = 0;
            foreach ($cfg->filter->rule as $r) {
                $iface = (string)$r->interface;
                if ((string)$r->floating === 'yes') {
                    $iface = 'Floating' . ($iface !== '' ? ': ' . $iface : '');
                }
                $this->addRef([
                    'source' => [$r->source->address, $r->source->network],
                    'source port' => $r->source->port,
                    'destination' => [$r->destination->address, $r->destination->network],
                    'destination port' => $r->destination->port,
                ], [
                    'key' => 'filter-legacy:' . $idx,
                    'group' => 'filter',
                    'section' => 'Filter',
                    'id' => (string)$idx,
                    'interface' => $iface,
                    'action' => (string)$r->type,
                    'description' => (string)$r->descr,
                    'enabled' => !self::isDisabled($r),
                    'url' => '/firewall_rules_edit.php?id=' . $idx,
                ]);
                $idx++;
            }
        }
        if (isset($cfg->OPNsense->Firewall->Filter->rules->rule)) {
            foreach ($cfg->OPNsense->Firewall->Filter->rules->rule as $r) {
                $uuid = (string)$r['uuid'];
                $descr = (string)$r->description;
                $iface = (string)$r->interface;
                $this->addRef([
                    'source' => $r->source_net,
                    'source port' => $r->source_port,
                    'destination' => $r->destination_net,
                    'destination port' => $r->destination_port,
                ], [
                    'key' => 'filter:' . $uuid,
                    'group' => 'filter',
                    'section' => 'Filter',
                    'id' => $uuid,
                    'interface' => $iface !== '' ? $iface : 'Floating',
                    'action' => (string)$r->action,
                    'description' => $descr,
                    'enabled' => self::isEnabled($r),
                    'url' => self::mvcUrl('/ui/firewall/filter', $descr, $iface),
                ]);
            }
        }
    }

    private function loadPortForwards(\SimpleXMLElement $cfg)
    {
        if (!isset($cfg->nat->rule)) {
            return;
        }
        $idx = 0;
        foreach ($cfg->nat->rule as $r) {
            $uuid = (string)$r['uuid'];
            $descr = (string)$r->descr;
            $iface = (string)$r->interface;
            $this->addRef([
                'source' => [$r->source->address, $r->source->network],
                'source port' => $r->source->port,
                'destination' => [$r->destination->address, $r->destination->network],
                'destination port' => $r->destination->port,
                'redirect target' => $r->target,
                'redirect port' => $r->{'local-port'},
            ], [
                'key' => 'dnat:' . ($uuid !== '' ? $uuid : $idx),
                'group' => 'nat',
                'section' => 'Port forward',
                'id' => $uuid !== '' ? $uuid : (string)$idx,
                'interface' => $iface,
                'action' => (string)$r->nordr === '1' ? 'no rdr' : 'rdr',
                'description' => $descr,
                'enabled' => !self::isDisabled($r),
                'url' => $uuid !== '' ? self::mvcUrl('/ui/firewall/d_nat', $descr, $iface)
                                      : '/firewall_nat_edit.php?id=' . $idx,
            ]);
            $idx++;
        }
    }

    private function loadOutboundNat(\SimpleXMLElement $cfg)
    {
        if (isset($cfg->nat->outbound->rule)) {
            $idx = 0;
            foreach ($cfg->nat->outbound->rule as $r) {
                $this->addRef([
                    'source' => $r->source->network,
                    'source port' => $r->sourceport,
                    'destination' => [$r->destination->address, $r->destination->network],
                    'destination port' => $r->dstport,
                    'translation target' => $r->target,
                ], [
                    'key' => 'outbound-legacy:' . $idx,
                    'group' => 'nat',
                    'section' => 'Outbound NAT',
                    'id' => (string)$idx,
                    'interface' => (string)$r->interface,
                    'action' => isset($r->nonat) && (string)$r->nonat !== '0' ? 'no nat' : 'nat',
                    'description' => (string)$r->descr,
                    'enabled' => !self::isDisabled($r),
                    'url' => '/firewall_nat_out_edit.php?id=' . $idx,
                ]);
                $idx++;
            }
        }
        if (isset($cfg->OPNsense->Firewall->Filter->snatrules->rule)) {
            foreach ($cfg->OPNsense->Firewall->Filter->snatrules->rule as $r) {
                $uuid = (string)$r['uuid'];
                $descr = (string)$r->description;
                $iface = (string)$r->interface;
                $this->addRef([
                    'source' => $r->source_net,
                    'source port' => $r->source_port,
                    'destination' => $r->destination_net,
                    'destination port' => $r->destination_port,
                    'translation target' => $r->target,
                    'translation port' => $r->target_port,
                ], [
                    'key' => 'snat:' . $uuid,
                    'group' => 'nat',
                    'section' => 'Source NAT',
                    'id' => $uuid,
                    'interface' => $iface,
                    'action' => (string)$r->nonat === '1' ? 'no nat' : 'nat',
                    'description' => $descr,
                    'enabled' => self::isEnabled($r),
                    'url' => self::mvcUrl('/ui/firewall/source_nat', $descr, $iface),
                ]);
            }
        }
    }

    private function loadOneToOneNat(\SimpleXMLElement $cfg)
    {
        if (isset($cfg->nat->onetoone)) {
            $idx = 0;
            foreach ($cfg->nat->onetoone as $r) {
                $this->addRef([
                    'internal' => $r->source->address,
                    'destination' => $r->destination->address,
                ], [
                    'key' => 'onetoone-legacy:' . $idx,
                    'group' => 'nat',
                    'section' => 'One-to-One NAT',
                    'id' => (string)$idx,
                    'interface' => (string)$r->interface,
                    'action' => (string)$r->type,
                    'description' => (string)$r->descr,
                    'enabled' => !self::isDisabled($r),
                    'url' => '/firewall_nat_1to1_edit.php?id=' . $idx,
                ]);
                $idx++;
            }
        }
        if (isset($cfg->OPNsense->Firewall->Filter->onetoone->rule)) {
            foreach ($cfg->OPNsense->Firewall->Filter->onetoone->rule as $r) {
                $uuid = (string)$r['uuid'];
                $descr = (string)$r->description;
                $iface = (string)$r->interface;
                $this->addRef([
                    'internal' => $r->source_net,
                    'destination' => $r->destination_net,
                ], [
                    'key' => 'onetoone:' . $uuid,
                    'group' => 'nat',
                    'section' => 'One-to-One NAT',
                    'id' => $uuid,
                    'interface' => $iface,
                    'action' => (string)$r->type,
                    'description' => $descr,
                    'enabled' => self::isEnabled($r),
                    'url' => self::mvcUrl('/ui/firewall/one_to_one', $descr, $iface),
                ]);
            }
        }
    }

    /**
     * rules referencing $name directly, plus rules referencing any alias that (transitively) contains $name
     */
    public function references($name)
    {
        $refs = array_values($this->direct[$name] ?? []);
        $seen = array_fill_keys(array_keys($this->direct[$name] ?? []), true);
        $visited = [$name => true];
        $queue = [[$name, []]];
        while (!empty($queue)) {
            [$current, $path] = array_shift($queue);
            foreach ($this->containers[$current] ?? [] as $parent) {
                if (isset($visited[$parent])) {
                    continue;   /* guards against nesting loops */
                }
                $visited[$parent] = true;
                $via = array_merge($path, [$parent]);
                foreach ($this->direct[$parent] ?? [] as $key => $ref) {
                    if (!isset($seen[$key])) {
                        $seen[$key] = true;
                        $ref['via'] = implode(' → ', $via);
                        $refs[] = $ref;
                    }
                }
                $queue[] = [$parent, $via];
            }
        }
        return $refs;
    }

    /**
     * true when $ip (single address) equals $item or lies within $item (CIDR notation)
     */
    public static function addressMatches($ip, $item)
    {
        $parts = explode('/', $item, 2);
        $net = @inet_pton($parts[0]);
        $addr = @inet_pton($ip);
        if ($net === false || $addr === false || strlen($net) !== strlen($addr)) {
            return false;
        }
        $maxbits = strlen($addr) * 8;
        $bits = isset($parts[1]) && ctype_digit($parts[1]) ? (int)$parts[1] : $maxbits;
        if ($bits > $maxbits) {
            return false;
        }
        $bytes = intdiv($bits, 8);
        if (substr($addr, 0, $bytes) !== substr($net, 0, $bytes)) {
            return false;
        }
        $rest = $bits % 8;
        if ($rest === 0) {
            return true;
        }
        $mask = (0xff << (8 - $rest)) & 0xff;
        return (ord($addr[$bytes]) & $mask) === (ord($net[$bytes]) & $mask);
    }

    /**
     * Which aliases and rules refer to a single IP address.
     *
     * @param string $ip validated single IPv4/IPv6 address
     * @param array|null $pfTables names of pf tables containing $ip (runtime, from "filter find_table_references"),
     *                             null when the lookup was not possible
     * @return array ['aliases' => [...], 'rules' => [...]]
     */
    public function addressReferences($ip, $pfTables)
    {
        $aliases = [];  /* name => info */
        $tableSet = array_fill_keys($pfTables ?? [], true);

        /* runtime: pf tables that contain the address (covers hosts, networks, FQDN, URL tables, GeoIP, nesting) */
        foreach (array_keys($tableSet) as $table) {
            $aliases[$table] = [
                'name' => $table,
                'type' => $this->aliases[$table]['type'] ?? '',
                'description' => $this->aliases[$table]['description'] ?? '',
                'uuid' => $this->aliases[$table]['uuid'] ?? '',
                'configured' => isset($this->aliases[$table]),
                'runtime' => true,
                'static' => false,
            ];
        }

        /* static: alias content from the configuration (also finds disabled aliases), incl. nesting */
        $queue = [];
        foreach ($this->aliasItems as $name => $items) {
            foreach ($items as $item) {
                if (self::addressMatches($ip, $item)) {
                    $queue[] = $name;
                    break;
                }
            }
        }
        while (!empty($queue)) {
            $name = array_shift($queue);
            if (!empty($aliases[$name]['static'])) {
                continue;
            }
            if (!isset($aliases[$name])) {
                $aliases[$name] = $this->aliases[$name] + ['configured' => true, 'runtime' => false];
            }
            $aliases[$name]['static'] = true;
            foreach ($this->containers[$name] ?? [] as $parent) {
                $queue[] = $parent;
            }
        }
        ksort($aliases, SORT_NATURAL | SORT_FLAG_CASE);

        /* rules: via matching aliases, via interface networks (pf tables __<if>_network), or literal addresses */
        $rules = [];
        $addRule = function ($ref, $match) use (&$rules) {
            $key = $ref['key'];
            if (!isset($rules[$key])) {
                $ref['matches'] = [];
                $rules[$key] = $ref;
            }
            if (!in_array($match, $rules[$key]['matches'])) {
                $rules[$key]['matches'][] = $match;
            }
            foreach ($ref['fields'] as $field) {
                if (!in_array($field, $rules[$key]['fields'])) {
                    $rules[$key]['fields'][] = $field;
                }
            }
        };
        foreach ($aliases as $name => $info) {
            if (!$info['configured']) {
                continue;
            }
            foreach ($this->direct[$name] ?? [] as $ref) {
                $addRule($ref, 'alias ' . $name);
            }
        }
        foreach ($this->ruleTokens as $entry) {
            foreach ($entry['tokens'] as [$tok, $field]) {
                if (isset($this->aliases[$tok]) || $tok === 'any') {
                    continue;
                }
                if (isset($tableSet['__' . $tok . '_network'])) {
                    $addRule($entry['rule'] + ['fields' => [$field], 'via' => ''], 'network ' . $this->interfaceLabel($tok));
                } elseif (strpbrk($tok, '.:') !== false && self::addressMatches($ip, $tok)) {
                    $addRule($entry['rule'] + ['fields' => [$field], 'via' => ''], 'address ' . $tok);
                }
            }
        }
        return ['aliases' => array_values($aliases), 'rules' => array_values($rules)];
    }

    public function exists($name)
    {
        return isset($this->aliases[$name]);
    }

    /**
     * one row per alias for the overview grid
     */
    public function rows()
    {
        $rows = [];
        foreach ($this->aliases as $name => $alias) {
            $refs = $this->references($name);
            $count = function ($test) use ($refs) {
                return count(array_filter($refs, $test));
            };
            $rows[] = $alias + [
                'filter' => $count(function ($r) {
                    return $r['group'] === 'filter';
                }),
                'nat' => $count(function ($r) {
                    return $r['group'] === 'nat';
                }),
                'direct' => $count(function ($r) {
                    return $r['via'] === '';
                }),
                'indirect' => $count(function ($r) {
                    return $r['via'] !== '';
                }),
                'total' => count($refs),
                'disabled_rules' => $count(function ($r) {
                    return !$r['enabled'];
                }),
                'nested_in' => implode(', ', $this->containers[$name] ?? []),
            ];
        }
        return $rows;
    }
}
