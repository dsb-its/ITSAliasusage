# os-itsaliasusage

Plugin for [OPNsense](https://opnsense.org/) that shows which filter and NAT rules use an alias. This lets you check which rules are affected before you change or delete an alias.

After installation, the overview is available under **Firewall → Diagnostics → Alias Usage**.

<!-- Add a screenshot: save it as docs/screenshot.png and uncomment the next line
![Alias usage overview](docs/screenshot.png)
-->

*[Deutsche Kurzfassung](#deutsch)*

## Installation

Signed, ready-to-install packages are available from our package repository. The setup guide (in German) also covers the OPNsense Business Edition:

**https://freepkg.opnsense.tools/**

Once the repository is set up, install the plugin under **System → Firmware → Plugins** or from the shell:

```sh
pkg install os-itsaliasusage
```

If the menu entry does not appear, click the OPNsense logo in the top left corner to reload the web interface.

## Removal

```sh
pkg delete os-itsaliasusage
```

## About this repository

This repository contains the source code as installed on the firewall. The `usr` folder corresponds to `/usr` on the firewall. The files used to build the package are not included.

## Reporting bugs and security issues

Please report bugs and suggestions as an issue. We handle them on a best-effort basis, without guaranteed response times.

Do not post configuration files, credentials or public IP addresses in issues.

Please do not report security vulnerabilities as an issue. Send them to [support@dsb-its.net](mailto:support@dsb-its.net) instead.

## Professional services

This plugin is developed by dsb IT-Services GmbH, Germany. We offer planning, setup, operation and training for OPNsense.

- [Contact](https://opnsense.tools/kontakt/)
- [Service and support](https://opnsense.tools/service-und-support/)
- [Training](https://opnsense.tools/schulungen/)
- [More plugins](https://opnsense.tools/produkte/)

## License

BSD-2-Clause, see [LICENSE](LICENSE).

This is not an official offering of the OPNsense project. OPNsense is a trademark of Deciso B.V.

---

## Deutsch

Das Plugin zeigt an, in welchen Filter- und NAT-Regeln ein Alias verwendet wird. So lässt sich vor dem Ändern oder Löschen prüfen, welche Regeln betroffen sind. Zu finden unter **Firewall → Diagnostics → Alias Usage**.

Fertige Pakete und eine deutsche Anleitung, auch für die Business Edition, gibt es unter **https://freepkg.opnsense.tools/**.

Fehler bitte als Issue melden, gerne auch auf Deutsch. Sicherheitslücken bitte nur per E-Mail an [support@dsb-its.net](mailto:support@dsb-its.net).

Wir unterstützen bei Planung, Einrichtung, Betrieb und Schulung rund um OPNsense: [Kontakt aufnehmen](https://opnsense.tools/kontakt/).
