{# ******************************************************************************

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
   
****************************************************************************** #}
{#
 # Copyright (C) 2026 dsb IT-Services GmbH
 # All rights reserved.
 #
 # Redistribution and use in source and binary forms, with or without
 # modification, are permitted provided that the following conditions are met:
 #
 # 1. Redistributions of source code must retain the above copyright notice,
 #    this list of conditions and the following disclaimer.
 #
 # 2. Redistributions in binary form must reproduce the above copyright
 #    notice, this list of conditions and the following disclaimer in the
 #    documentation and/or other materials provided with the distribution.
 #
 # THIS SOFTWARE IS PROVIDED ``AS IS'' AND ANY EXPRESS OR IMPLIED WARRANTIES,
 # INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY
 # AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE
 # AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY,
 # OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 # SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 # INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 # CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 # ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 # POSSIBILITY OF SUCH DAMAGE.
 #}

<script>
    'use strict';

    /* own escaping helper: htmlSafe() from opnsense_ui.js does not exist in older OPNsense versions */
    function escapeHtml(value) {
        return String(value ?? '')
            .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
    }

    /* table of rule references; matchColumn: 'via' (alias chain) or 'matches' (address lookup) */
    function buildRuleTable(rows, matchColumn) {
        const $table = $('<table class="table table-condensed table-striped"/>');
        $table.append(
            $('<thead/>').append($('<tr/>')
                .append($('<th/>').text('{{ lang._('Section') }}'))
                .append($('<th/>').text('{{ lang._('Interface') }}'))
                .append($('<th/>').text('{{ lang._('Action') }}'))
                .append($('<th/>').text('{{ lang._('Description') }}'))
                .append($('<th/>').text('{{ lang._('Field') }}'))
                .append($('<th/>').text(matchColumn === 'matches' ? '{{ lang._('Matched by') }}' : '{{ lang._('Via alias') }}'))
            )
        );
        const $body = $('<tbody/>');
        rows.forEach(function (ref) {
            const $tr = $('<tr/>');
            if (!ref.enabled) {
                $tr.addClass('text-muted');
            }
            const label = (ref.description || '') !== '' ? ref.description : '(' + ref.id + ')';
            const $link = $('<a/>', {href: ref.url, target: '_blank'}).text(label);
            if (!ref.enabled) {
                $link.append(document.createTextNode(' ({{ lang._('disabled') }})'));
            }
            const match = matchColumn === 'matches' ? (ref.matches || []).join(', ') : (ref.via || '');
            $tr.append($('<td/>').text(ref.section))
               .append($('<td/>').text(ref.interface_label || ref.interface))
               .append($('<td/>').text(ref.action))
               .append($('<td/>').append($link))
               .append($('<td/>').text((ref.fields || []).join(', ')))
               .append($('<td/>').text(match));
            $body.append($tr);
        });
        return $table.append($body);
    }

    function showAliasRefs(name, column) {
        ajaxGet('/api/itsaliasusage/usage/refs/' + encodeURIComponent(name), {}, function (data) {
            const rows = (data.rows || []).filter(function (ref) {
                switch (column) {
                    case 'filter': return ref.group === 'filter';
                    case 'nat': return ref.group === 'nat';
                    case 'direct': return ref.via === '';
                    case 'indirect': return ref.via !== '';
                    default: return true;
                }
            });
            const $msg = rows.length > 0
                ? buildRuleTable(rows, 'via')
                : $('<div class="alert alert-info"/>').text('{{ lang._('No rules use this alias.') }}');
            BootstrapDialog.show({
                title: '{{ lang._('Rules using alias') }} ' + name,
                message: $('<div/>').append($msg),
                size: BootstrapDialog.SIZE_WIDE,
                type: BootstrapDialog.TYPE_INFO,
                buttons: [{
                    label: '{{ lang._('Close') }}',
                    action: function (dialog) { dialog.close(); }
                }]
            });
        });
    }

    $(document).ready(function () {
        let ipFilter = '';

        $("#grid-alias-usage").UIBootgrid({
            search: '/api/itsaliasusage/usage/search',
            options: {
                selection: false,
                multiSelect: false,
                rowCount: [50, 100, 200, -1],
                requestHandler: function (request) {
                    request['only'] = $('#usage_filter').val();
                    if (ipFilter !== '') {
                        request['ip'] = ipFilter;
                    }
                    return request;
                },
                formatters: {
                    alias: function (column, row) {
                        const style = row.enabled ? '' : ' class="text-muted"';
                        return `<a href="/ui/firewall/alias#edit=${encodeURIComponent(row.uuid || '')}" target="_blank"${style}>${escapeHtml(row.name)}</a>`;
                    },
                    count: function (column, row) {
                        const value = parseInt(row[column.id]) || 0;
                        if (value === 0) {
                            return '<span class="text-muted">0</span>';
                        }
                        return `<a href="#" class="alias-usage-refs" data-name="${escapeHtml(row.name)}" data-column="${column.id}">${value}</a>`;
                    },
                    total: function (column, row) {
                        if (!(parseInt(row.total) > 0)) {
                            return '<span class="label label-default">{{ lang._('unused') }}</span>';
                        }
                        let html = `<a href="#" class="alias-usage-refs" data-name="${escapeHtml(row.name)}"><strong>${parseInt(row.total)}</strong></a>`;
                        if (row.disabled_rules > 0) {
                            html += ` <small class="text-muted">(${parseInt(row.disabled_rules)} {{ lang._('disabled') }})</small>`;
                        }
                        return html;
                    }
                }
            }
        });

        $('#usage_filter').on('changed.bs.select', function () {
            $('#grid-alias-usage').bootgrid('reload');
        });
        $('#usage_toolbar').detach().insertBefore('#grid-alias-usage-header .search');

        function setIpFilter(ip) {
            ipFilter = ip;
            if (ip === '') {
                $('#ip_filter_badge').addClass('hidden');
            } else {
                $('#ip_filter_value').text(ip);
                $('#ip_filter_badge').removeClass('hidden');
            }
            $('#grid-alias-usage').bootgrid('reload');
        }
        $('#ip_filter_clear').on('click', function (e) {
            e.preventDefault();
            setIpFilter('');
        });

        $(document).on('click', '.alias-usage-refs', function (e) {
            e.preventDefault();
            showAliasRefs($(this).data('name'), $(this).data('column') || '');
        });

        /* Find references: aliases and rules that refer to an IP address */
        $('#find_address_refs').on('click', function (e) {
            e.preventDefault();
            let lastIp = '';
            const $input = $('<input type="text" class="form-control"/>')
                .attr('placeholder', '{{ lang._('e.g. 192.168.1.10 or 2001:db8::1') }}');
            const $btn = $('<button type="button" class="btn btn-default"><i class="fa fa-search fa-fw"></i></button>');
            const $results = $('<div style="margin-top: 15px;"/>');
            const $form = $('<div/>')
                .append($('<p/>').text('{{ lang._('Enter an IP address to show in which aliases and in which filter or NAT rules it is used.') }}'))
                .append($('<div class="input-group"/>').append($input).append($('<span class="input-group-btn"/>').append($btn)))
                .append($results);

            const dialog = BootstrapDialog.show({
                title: '{{ lang._('Find references') }}',
                message: $form,
                size: BootstrapDialog.SIZE_WIDE,
                type: BootstrapDialog.TYPE_DEFAULT,
                buttons: [{
                    id: 'apply-ip-filter',
                    label: '{{ lang._('Apply as filter') }}',
                    cssClass: 'btn-default',
                    action: function (dlg) {
                        if (lastIp !== '') {
                            setIpFilter(lastIp);
                            dlg.close();
                        }
                    }
                }, {
                    label: '{{ lang._('Close') }}',
                    cssClass: 'btn-primary',
                    action: function (dlg) { dlg.close(); }
                }],
                onshown: function () {
                    dialog.getButton('apply-ip-filter').disable();
                    $input.focus();
                }
            });

            function search() {
                const ip = $input.val().trim();
                if (ip === '' || $btn.find('i').hasClass('fa-spinner')) {
                    return;
                }
                $btn.find('i').removeClass('fa-search').addClass('fa-spinner fa-pulse');
                ajaxCall('/api/itsaliasusage/usage/address', {'ip': ip}, function (data, status) {
                    $btn.find('i').removeClass('fa-spinner fa-pulse').addClass('fa-search');
                    $results.empty();
                    if (status !== 'success' || !data || data.status !== 'ok') {
                        lastIp = '';
                        dialog.getButton('apply-ip-filter').disable();
                        $results.append($('<div class="alert alert-warning"/>').text(
                            '{{ lang._('Not a valid IP address.') }}'
                        ));
                        return;
                    }
                    lastIp = data.ip;
                    dialog.getButton('apply-ip-filter').enable();
                    if (!data.runtime_lookup) {
                        $results.append($('<div class="alert alert-warning"/>').text(
                            '{{ lang._('The lookup in the active pf tables failed. Only alias contents from the configuration were evaluated (no FQDN, URL table or GeoIP aliases).') }}'
                        ));
                    }

                    /* aliases */
                    $results.append($('<h4/>').text('{{ lang._('Aliases') }} (' + data.aliases.length + ')'));
                    if (data.aliases.length === 0) {
                        $results.append($('<div class="alert alert-info"/>').text('{{ lang._('No alias contains this address.') }}'));
                    } else {
                        const $list = $('<div class="list-group"/>');
                        data.aliases.forEach(function (alias) {
                            const $item = $('<a href="#" class="list-group-item"/>');
                            $item.append($('<strong/>').text(alias.name));
                            if (alias.type) {
                                $item.append($('<span class="text-muted"/>').text('  ' + alias.type));
                            }
                            if (alias.description) {
                                $item.append($('<span/>').text(' – ' + alias.description));
                            }
                            if (!alias.configured) {
                                $item.append($('<span class="label label-default pull-right"/>').text('{{ lang._('internal') }}'));
                            } else if (!alias.runtime && data.runtime_lookup) {
                                $item.append($('<span class="label label-warning pull-right"/>').text('{{ lang._('configuration only (inactive?)') }}'));
                            }
                            $item.on('click', function (ev) {
                                ev.preventDefault();
                                if (alias.configured) {
                                    showAliasRefs(alias.name, '');
                                }
                            });
                            $list.append($item);
                        });
                        $results.append($list);
                    }

                    /* rules */
                    $results.append($('<h4/>').text('{{ lang._('Rules') }} (' + data.rules.length + ')'));
                    if (data.rules.length === 0) {
                        $results.append($('<div class="alert alert-info"/>').text('{{ lang._('No filter or NAT rule refers to this address.') }}'));
                    } else {
                        $results.append(buildRuleTable(data.rules, 'matches'));
                    }
                });
            }
            $btn.on('click', search);
            $input.on('keypress', function (ev) {
                if (ev.which === 13) {
                    ev.preventDefault();
                    search();
                }
            });
        });
    });
</script>

<div class="hidden">
    <div id="usage_toolbar" class="btn-group">
        <span id="ip_filter_badge" class="hidden" style="margin-right: 10px;">
            <span class="label label-info" style="font-size: 90%;">
                {{ lang._('Address') }}: <span id="ip_filter_value"></span>
                <a href="#" id="ip_filter_clear" style="color: inherit; margin-left: 5px;" title="{{ lang._('Remove filter') }}"><i class="fa fa-times"></i></a>
            </span>
        </span>
        <button id="find_address_refs" type="button" class="btn btn-default" title="{{ lang._('Look up which aliases and rules refer to an IP address') }}">
            <i class="fa fa-search fa-fw"></i> {{ lang._('Find references') }}
        </button>
        <select id="usage_filter" class="selectpicker" data-width="200px">
            <option value="">{{ lang._('All aliases') }}</option>
            <option value="used">{{ lang._('Used in rules') }}</option>
            <option value="unused">{{ lang._('Not used in rules') }}</option>
        </select>
    </div>
</div>

<div class="content-box __mb">
    <table id="grid-alias-usage" class="table table-condensed table-hover table-striped table-responsive">
        <thead>
            <tr>
                <th data-column-id="uuid" data-type="string" data-identifier="true" data-visible="false">UUID</th>
                <th data-column-id="name" data-type="string" data-formatter="alias">{{ lang._('Alias') }}</th>
                <th data-column-id="type" data-type="string" data-width="120">{{ lang._('Type') }}</th>
                <th data-column-id="description" data-type="string">{{ lang._('Description') }}</th>
                <th data-column-id="filter" data-type="numeric" data-width="90" data-formatter="count">{{ lang._('Filter') }}</th>
                <th data-column-id="nat" data-type="numeric" data-width="90" data-formatter="count">{{ lang._('NAT') }}</th>
                <th data-column-id="direct" data-type="numeric" data-width="90" data-formatter="count">{{ lang._('Direct') }}</th>
                <th data-column-id="indirect" data-type="numeric" data-width="90" data-formatter="count">{{ lang._('Indirect') }}</th>
                <th data-column-id="total" data-type="numeric" data-width="150" data-formatter="total">{{ lang._('Total') }}</th>
                <th data-column-id="nested_in" data-type="string">{{ lang._('Nested in alias') }}</th>
            </tr>
        </thead>
        <tbody>
        </tbody>
    </table>
    <div class="col-md-12 __mt __mb">
        <small class="text-muted">
            {{ lang._('Evaluated are filter rules and NAT rules (port forward, outbound/source NAT, one-to-one NAT). "Indirect" counts rules that use an alias containing this alias. "Find references" checks an IP address against the active pf tables and the alias contents in the configuration. The list only reads the configuration and changes nothing.') }}
        </small>
    </div>
</div>
