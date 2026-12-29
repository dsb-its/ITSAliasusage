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

namespace ITS\ITSAliasusage\Api;

use OPNsense\Base\ApiControllerBase;
use OPNsense\Core\Backend;
use OPNsense\Core\Config;
use ITS\ITSAliasusage\UsageIndex;

/**
 * read only:
 *   GET/POST /api/itsaliasusage/usage/search          overview (optional: only=used|unused, ip=<address>)
 *   GET      /api/itsaliasusage/usage/refs/<alias>    rules using an alias
 *   POST     /api/itsaliasusage/usage/address         aliases and rules referring to an address (ip=<address>)
 */
class UsageController extends ApiControllerBase
{
    private function index()
    {
        return new UsageIndex(Config::getInstance()->object());
    }

    /**
     * @return string|null normalized single IP address or null when invalid
     */
    private static function validIp($value)
    {
        $value = trim((string)$value);
        if ($value === '' || filter_var($value, FILTER_VALIDATE_IP) === false) {
            return null;
        }
        return inet_ntop(inet_pton($value));
    }

    /**
     * pf tables containing $ip, using the same backend call as Firewall: Diagnostics: Aliases "Find references".
     * @return array|null table names, null when the lookup failed
     */
    private static function pfTables($ip)
    {
        $response = json_decode((new Backend())->configdpRun('filter find_table_references', [$ip]), true);
        if (!is_array($response) || ($response['status'] ?? '') !== 'ok') {
            return null;
        }
        return is_array($response['matches'] ?? null) ? $response['matches'] : [];
    }

    private function addressLookup($ip)
    {
        $index = $this->index();
        $tables = self::pfTables($ip);
        return [$index, $tables, $index->addressReferences($ip, $tables)];
    }

    public function searchAction()
    {
        $rows = $this->index()->rows();
        $filters = [];

        $only = (string)$this->request->get('only');
        if ($only === 'unused') {
            $filters[] = function ($row) {
                return $row['total'] === 0;
            };
        } elseif ($only === 'used') {
            $filters[] = function ($row) {
                return $row['total'] > 0;
            };
        }

        $ip = self::validIp($this->request->get('ip'));
        if ($ip !== null) {
            [, , $result] = $this->addressLookup($ip);
            $names = array_fill_keys(array_column($result['aliases'], 'name'), true);
            $filters[] = function ($row) use ($names) {
                return isset($names[$row['name']]);
            };
        }

        $filter = empty($filters) ? null : function ($row) use ($filters) {
            foreach ($filters as $f) {
                if (!$f($row)) {
                    return false;
                }
            }
            return true;
        };
        return $this->searchRecordsetBase($rows, ['name', 'type', 'description', 'nested_in'], 'name', $filter);
    }

    public function refsAction($name = null)
    {
        $index = $this->index();
        $name = (string)$name;
        if (!$index->exists($name)) {
            return ['status' => 'error', 'message' => 'unknown alias', 'rows' => []];
        }
        return ['status' => 'ok', 'name' => $name, 'rows' => $index->references($name)];
    }

    public function addressAction()
    {
        $ip = self::validIp($this->request->getPost('ip') ?? $this->request->get('ip'));
        if ($ip === null) {
            return ['status' => 'error', 'message' => 'invalid address'];
        }
        [, $tables, $result] = $this->addressLookup($ip);
        return [
            'status' => 'ok',
            'ip' => $ip,
            'runtime_lookup' => $tables !== null,
            'aliases' => $result['aliases'],
            'rules' => $result['rules'],
        ];
    }
}
