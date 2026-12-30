=== Strona Dobra – Kontrolki bezpieczeństwa ===
Contributors: stronadobra
Tags: security, application passwords, activity log, malware, admin
Requires at least: 6.5
Tested up to: 7.2
Requires PHP: 7.4
Stable tag: 1.8.1
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

A plain-language security dashboard with red and yellow warning lights for the quiet changes an attacker leaves behind.

== Description ==

**Kontrolki bezpieczeństwa** (Polish for "security indicators") collects in one place the things that usually change quietly after a WordPress site is broken into, and shows them as lights:

* **red** – check it now (for example a new administrator account, a new application password, a new file in `mu-plugins`),
* **yellow** – confirm once or take a look,
* **green** – all good.

Every light comes with a plain-language explanation: what happened, when, who it concerns and what to do next. Lights are grouped into topics (for example "Administrator accounts", "Application passwords"), most important first. You can mark them as reviewed one by one or from a checklist – a light comes back only when something changes again.

The plugin interface is in English and can be translated on translate.wordpress.org, where a Polish translation is on its way. It is written for site owners who are not security specialists.

= What it checks (no other plugins needed) =

* **Administrator accounts**, read directly from the database – including accounts hidden from the Users screen, administrative capabilities granted without a role, and an existing account that was given the administrator role (whatever its registration date).
* **Application passwords**, read directly from the database – including passwords created by a script, bypassing the admin screens (a password that appears is treated as new even if its creation date was faked). A separate light shows when an application password belongs to an administrator.
* **Accounts named like those used in a known attack** (for example `firstname.lastname27@random-domain`).
* **Auto-loaded files** – `wp-content/mu-plugins` (listed the same way WordPress loads them, so including file names that start with a dot) and drop-ins (for example `advanced-cache.php`): new files, changed files and files with code that creates accounts or application passwords. Files of popular caching plugins are recognised, but only when that plugin is active.
* **Important settings** changed in the database without a trace in the logs (site address, administrator e-mail, default role, registration, theme, active plugins). A change counts as explained only when WP Activity Log recorded that exact change (for example the same new address or the same plugin).
* **Code in content** – scripts and obfuscated code in posts, approved comments and options. The whole script or tag is fingerprinted, so a change anywhere in reviewed code turns the light on again.
* **Database structure** – new tables, triggers, events and routines that WordPress does not use, and the privileges of the database user.

If a part of the check fails (for example a database error), the plugin keeps showing the last good results for it, says so at the top of the page and does not report "all calm". On very large sites some checks are limited (for example the newest 5,000 posts with code-like content); the plugin then says which part was checked.

= With other plugins (when installed) =

* **WP Activity Log** – failed and successful logins (including logins from new addresses), new accounts, role changes, plugin, theme and settings changes.
* **Wordfence** – open scanner issues and successful logins from addresses that Wordfence blocked before.

The plugin only reads data from these plugins. It does not change anything in them and does not include their code.

= CERT Polska (optional) =

Organisations registered in [moje.cert.pl](https://moje.cert.pl/) – the service of CERT Polska, the Polish national computer emergency response team – get free external scans of their domains and information about password leaks. Kontrolki can show these results next to the other lights:

* **high** findings from the scan – a red light,
* **medium** findings and new password leaks with addresses in your domain – a yellow light,
* **low** findings – listed on the plugin page only,
* the date of the last scan – in the "Security status" list on the dashboard widget.

A finding marked as ignored in moje.cert.pl is skipped. A light goes out by itself when CERT Polska stops reporting the problem.

The connection is turned off by default. To turn it on, create an API token in moje.cert.pl, add it to `wp-config.php` and tick "CERT Polska" in the plugin settings:

`define( 'KONTROLKI_CERT_TOKEN', 'your-token' );`

The token is never entered in the admin screens and never stored in the database, so it is not part of database backups, and someone who takes over an admin account cannot read or replace it. (Someone who can run PHP code on the server can still read `wp-config.php`.)

= External monitoring (optional) =

A security plugin that has been deactivated or deleted cannot warn anyone. That is why Kontrolki can give you a private status address for an external uptime monitor (for example UptimeRobot, whose free plan includes keyword monitoring every 5 minutes).

* The address answers with a single word: `KONTROLKI-OK` when everything is fine, `KONTROLKI-ALARM` when a red light is on, when a key part of the check failed or is more than 3 hours old, when the site is not on HTTPS, or when the Wordfence firewall is turned off.
* Set the monitor to alert you when the word `KONTROLKI-OK` is missing. You will then get an alert when a red light comes on, when the plugin is deactivated or deleted, and when the site stops responding.
* The address works only with a secret key, is never cached and is not indexed by search engines. The key can also be sent in the `X-Kontrolki-Key` header, so it does not appear in server logs. You can generate a new key at any time; the old address then stops working. Turning the monitor off deletes the key; turning it on again creates a new one.
* It is turned off by default. Turn it on in the plugin settings.

= Security and privacy =

* Only administrators (the `manage_options` capability) can see the lights. Other users do not see the page or the dashboard widget.
* The plugin does not change WordPress content, users, other plugins or files – it only reads them. It writes only its own data: its settings (`kontrolki_settings`), its state (`kontrolki_state` – what you marked as reviewed, the accepted values it compares against, which e-mails were sent and when the hourly task last ran), the results of the last database check (`kontrolki_dbscan` – including short fragments of code it found and a list of when administrator accounts, application passwords and auto-loaded files were first seen), the last CERT Polska data (`kontrolki_cert`), the number shown on the menu (`kontrolki_count`), a short-lived lock and a 2-minute cache, and its hourly WP-Cron task. A copy from the older `kontrolki-bezpieczenstwa` folder may get an extra uninstall entry, so that deleting it does not remove the shared settings.
* Old entries are removed automatically: the sent-e-mail history after 60 days, the reviewed history of log events after 400 days, and accepted results of things that no longer exist after the next complete check. Deleting the plugin removes all its data.
* Direct database reads bypass the WordPress option and user filters, so another plugin cannot easily hide an account or a setting from the check (code running on the server can still interfere with the database layer itself).
* By default it does not connect to any external server and does not send data off the site. The exceptions are e-mail notifications, sent by WordPress to the address in the settings (they can be turned off), and the optional CERT Polska connection described below.
* E-mails are brief by default: what lit up and when, with a link to the plugin page – no IP addresses, account names or code fragments. Full details can be turned on in the settings. When the notification address is changed, the previous address gets a short notice. In copied and e-mailed details, values that look like passwords, keys or tokens are hidden.
* The optional status address for an external monitor is off by default. When turned on, it reveals only one word (`KONTROLKI-OK` or `KONTROLKI-ALARM`) and only to requests that carry the secret key. The plugin does not contact the monitoring service – the service visits the address.

== External services ==

This plugin can connect to the API of **moje.cert.pl**, a service run by CERT Polska (NASK – National Research Institute, Poland), to show the results of external security scans of your domain and the number of password leaks with addresses in your domain.

* **When:** only after an administrator adds an API token to `wp-config.php` and turns on "CERT Polska" in the plugin settings. Then every 6 hours from the plugin's hourly WP-Cron task (after a failed attempt – again after 2 hours), when the CERT settings are saved, and when an administrator clicks "Fetch now from moje.cert.pl". One fetch makes at most 13 requests, each with a 10-second timeout, and stops after about 45 seconds in total.
* **What is sent:** the API token (in the `Authorization` header), the domain name and the organisation identifier in moje.cert.pl. Only read requests (HTTP GET) are made, only to `https://moje.cert.pl/api/v1/`, without following redirects.
* **What is stored:** the domain's last scan dates, the list of open scan findings (severity, description, address) and the number and date of password leaks. E-mail addresses and passwords from leaks are never downloaded. Data fetched for another domain or organisation is not kept. The stored data, and what was marked as reviewed for it, is deleted when the connection is turned off, when the domain or organisation is changed, or when the plugin is deleted.
* moje.cert.pl terms of service: https://moje.cert.pl/terms/
* moje.cert.pl privacy policy: https://moje.cert.pl/privacy-policy/

== Installation ==

1. Upload and activate the plugin.
2. The lights appear on the Dashboard, together with a short security status list (HTTPS, Wordfence, file editor). Details and settings are under Settings → Security indicators (Settings → Kontrolki in Polish).
3. On the first run some lights are yellow – these are your current administrator accounts, application passwords and auto-loaded files, to confirm once. If you know them, mark them as reviewed.

== Frequently Asked Questions ==

= Do I need WP Activity Log or Wordfence? =

No. Without them the database, application password and file checks work. With WP Activity Log you also see logins and changes made in the admin screens, and with Wordfence – the results of its scanner.

= Does the plugin fix or delete anything? =

No. It only shows what it found and suggests what to do. The decision is always yours.

= A light is red, but it was me. What now? =

Click "Mark as reviewed". The light goes out and comes back only when something changes again.

= Why is an application password on an administrator account yellow? =

Anyone who learns such a password has full control of the site through the REST API. It is safer to create a separate account for the application with a lower role (for example Editor). The steps are in the light's details. If the application really needs administrator rights, mark the light as reviewed.

= How do I get an alert when the plugin is deactivated or deleted? =

Turn on "External monitor" in the settings and copy the address. In UptimeRobot (or a similar service) add a Keyword monitor with that address and the keyword `KONTROLKI-OK`, and choose to be alerted when the keyword is missing. If someone deactivates or deletes the plugin – or the site goes down – the keyword disappears and the service sends you an alert.

= How do I connect CERT Polska? =

Your organisation and domain must be registered in moje.cert.pl. Create an API token there, add `define( 'KONTROLKI_CERT_TOKEN', 'your-token' );` to `wp-config.php` above the line "That's all, stop editing", then tick "CERT Polska" in Settings → Security indicators and save. The plugin finds your organisation by the site's domain; if your account has several organisations, enter the identifier of the right one in the settings.

= Why can't I paste the CERT token in the settings? =

On purpose. A token kept in `wp-config.php` is not in the database or its backups, and someone who takes over an administrator account in the admin screens cannot read or replace it. If the token leaks anyway, delete it in moje.cert.pl and create a new one.

= Does it work on WordPress Multisite? =

Not yet. In a network the user accounts and the WP Activity Log are shared by all sites, so the administrator of one site could see data of other sites. On a network the plugin does nothing except show a notice to network administrators.

= What happens on a very large site? =

Some checks read a limited number of records (for example the newest 5,000 posts and 2,000 comments with code-like content, or 100,000 user accounts). When a limit is reached, the plugin says so at the top of the page and in the "Database check" table, and the lights cover only the checked part.

= Which languages does the plugin support? =

The interface is in English. Translations, Polish included, are made on translate.wordpress.org, and WordPress installs them automatically for sites and user profiles set to that language.

= I installed the plugin from a zip file before (folder `kontrolki-bezpieczenstwa`). =

Deactivate the old copy, activate this one, then delete the old copy on the Plugins screen. Settings, the reviewed history and the monitor key are shared and stay.

= I used "Lampki bezpieczeństwa dla WP Activity Log" before. =

That is the previous name of this plugin. Settings and the reviewed history are copied automatically. Deactivate the old version, activate this one, then delete the old version.

== Changelog ==

= 1.8.1 =
* The SQL code of database triggers, jobs and routines is shown, copied and e-mailed with text in quotes and other values that look like passwords or keys hidden. Values saved by earlier versions are hidden too; the fingerprints stay the same, so reviewed items stay reviewed.
* Translations now come from translate.wordpress.org and are no longer bundled with the plugin.
* Notices about a second copy of the plugin, its previous version and WordPress Multisite appear only on the Plugins screen (the one about the previous version also on the plugin page).
* The dashboard widget uses the default position. You can move it, and WordPress remembers where.

= 1.8.0 =
* A failed or outdated check no longer looks like "all calm": the plugin keeps the last good results for that part, shows the problem at the top, and the monitor answers `KONTROLKI-ALARM`. The monitor also alarms when the site is not on HTTPS or the Wordfence firewall is off.
* Giving the administrator role to an existing account, an application password with a faked creation date and a file with a faked date now turn on a red light (the plugin remembers what it has already seen).
* Reviewing a yellow light about failed logins no longer hides a later successful login from that address. A light that turns from yellow to red sends a new e-mail.
* Logins from addresses blocked by Wordfence are shown per address and account, only from the day of the first block.
* `mu-plugins` files whose name starts with a dot are checked too; caching-plugin files are trusted only when that plugin is active.
* Settings changes count as explained only when WP Activity Log recorded the exact change.
* Large sites: the newest records are checked first, and the plugin says when a check was limited. Long lists of lights are split into pages.
* E-mails are brief by default (new "Details in e-mails" setting). The notification address is kept in the plugin settings, and the previous address is told when it changes. Passwords and keys in copied details are hidden.
* "Mark all as reviewed" marks only the lights you saw on the page.
* CERT Polska: data is tied to the configured domain and organisation, a reply without results is treated as an error, an unknown severity is shown as medium, and one fetch takes at most about 45 seconds.
* WordPress Multisite: the plugin now does nothing on a network and says so.
* The menu badge no longer recalculates all lights on every admin screen.

= 1.7.0 =
* The interface is now in English, with a Polish translation included (the plugin page and the dashboard widget follow the user's language, e-mails follow the site language). The plugin is ready for translations on translate.wordpress.org.
* Database check results are recalculated when the language changes, so they are always shown in the current language.

= 1.6.4 =
* Dashboard widget button renamed to "Otwórz Kontrolki".
* "Wygeneruj nowy klucz" (new monitor key) button moved next to the monitor address it changes.

= 1.6.3 =
* New name: Strona Dobra – Kontrolki bezpieczeństwa (folder `strona-dobra-kontrolki-bezpieczenstwa`). Settings stay. Deleting a copy from the old folder no longer removes the shared settings.

= 1.6.2 =
* "Skan CERT Polska" row in the security status list, with the date of the last scan. `Kontrolki_Bezpieczenstwa::cert_status()` returns it for other dashboard plugins.
* The scan date is read also when moje.cert.pl returns it in a different place; when it is missing, the plugin page shows the field names of the reply.

= 1.6.1 =
* Dashboard widget: "Stan zabezpieczeń" (security status) list – HTTPS, Wordfence firewall, login protection and scan, and the file editor in the admin screens. Another plugin can hide it with the `kontrolki_widget_status` filter.

= 1.6.0 =
* Optional connection to moje.cert.pl (CERT Polska): external scan findings and password leaks as lights, the date of the last scan on the dashboard widget. The API token is read only from `wp-config.php`.

= 1.5.1 =
* The plugin page moved to Settings → Kontrolki (no longer inside the WP Activity Log menu).

= 1.5.0 =
* New name: Kontrolki bezpieczeństwa (previously: Lampki bezpieczeństwa dla WP Activity Log). Settings are copied automatically.
* Works without WP Activity Log.
* Styles and script moved to separate files.
* Optional status address for external uptime monitors (KONTROLKI-OK / KONTROLKI-ALARM), protected by a secret key.

= 1.4.0 =
* Application passwords read directly from the database; a light for application passwords on administrator accounts.
* Accounts named like those used in a known attack.
* Watching files in `mu-plugins` and drop-ins.

= 1.3.0 =
* Checklist: select several lights and mark them as reviewed together.
