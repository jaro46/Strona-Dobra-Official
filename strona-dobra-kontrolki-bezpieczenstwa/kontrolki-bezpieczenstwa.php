<?php
/**
 * Plugin Name:       Strona Dobra – Kontrolki bezpieczeństwa
 * Description:       Red and yellow lights when something important for security happens on the site: new administrator accounts, application passwords, auto-loaded files, suspicious code in the database, plus WP Activity Log events, Wordfence data and moje.cert.pl scan results (if available). Dashboard widget, details, copying and e-mails.
 * Version:           1.8.1
 * Requires at least: 6.5
 * Requires PHP:      7.4
 * License:           GPL-2.0-or-later
 * License URI:       https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain:       strona-dobra-kontrolki-bezpieczenstwa
 * Domain Path:       /languages
 *
 * The checks only READ data: WP Activity Log and Wordfence logs (if installed), the database and auto-loaded files.
 * The plugin writes only its own options (settings, the last check result with short fragments of what was found,
 * what was marked as reviewed, the e-mail history), its hourly WP-Cron job and – on the Plugins screen – removes the
 * uninstall entry of an older copy of itself. It sends no data off the site – except e-mail to the address from the
 * settings and, only if an administrator turns it on, requests to the moje.cert.pl API (CERT Polska) with a token from wp-config.php.
 *
 * Direct database queries are intentional here: the plugin reads tables of other plugins (WP Activity Log, Wordfence)
 * and raw values from WordPress tables, bypassing the option and user filters that a malicious plugin could hook into
 * (code running on the server can still interfere with $wpdb itself).
 * Results are cached (option kontrolki_dbscan, recalculated hourly), so the queries do not run on every page view.
 *
 * phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
 */

defined( 'ABSPATH' ) || exit;

/*
 * If another copy of this plugin is already running (usually an old one, in the folder used before the rename), this copy
 * does not start – otherwise PHP would fail on a duplicate class. It starts by itself once the other copy is deactivated.
 * We compare files rather than just the class name, because PHP registers the class from this file before the file runs.
 */
if ( class_exists( 'Kontrolki_Bezpieczenstwa', false ) && ( new ReflectionClass( 'Kontrolki_Bezpieczenstwa' ) )->getFileName() !== __FILE__ ) {
	add_action(
		'admin_notices',
		static function () {
			// Only on the Plugins screen, where it can be acted on.
			if ( current_user_can( 'manage_options' ) && 'plugins.php' === ( isset( $GLOBALS['pagenow'] ) ? $GLOBALS['pagenow'] : '' ) ) {
				echo '<div class="notice notice-warning"><p><strong>' . esc_html__( 'Security indicators:', 'strona-dobra-kontrolki-bezpieczenstwa' ) . '</strong> ' . wp_kses_post( /* translators: %s: URL of the Plugins screen */ sprintf( __( 'two copies of this plugin are active, so only the older one runs. On the <a href="%s">Plugins</a> screen, deactivate the one without “Strona Dobra” in its name – the settings are shared and will stay.', 'strona-dobra-kontrolki-bezpieczenstwa' ), esc_url( admin_url( 'plugins.php' ) ) ) ) . '</p></div>';
			}
		}
	);
	return;
}

final class Kontrolki_Bezpieczenstwa {

	const VERSION          = '1.8.1';
	const TESTED_WSAL      = '5.7.0';
	const OPT_SETTINGS     = 'kontrolki_settings';
	const OPT_STATE        = 'kontrolki_state';
	const OPT_DBSCAN       = 'kontrolki_dbscan';
	const CACHE_KEY        = 'kontrolki_cache';
	const CRON_HOOK        = 'kontrolki_hourly';
	const PAGE_SLUG        = 'kontrolki-bezpieczenstwa';
	const CAP              = 'manage_options';
	const OPT_MIGRATED     = 'kontrolki_migrated';
	const OPT_CERT         = 'kontrolki_cert';
	const CERT_API         = 'https://moje.cert.pl/api/v1/';
	const CERT_EVERY       = 21600; // 6 hours

	/** Options of the previous version ("Lampki bezpieczeństwa dla WP Activity Log") – copied once, on first run. */
	const OLD_OPTIONS = array(
		'wsal_lampki_settings' => 'kontrolki_settings',
		'wsal_lampki_state'    => 'kontrolki_state',
		'wsal_lampki_dbscan'   => 'kontrolki_dbscan',
	);
	const LOGIN_OK         = 1000;
	const LOGIN_FAIL_KNOWN = 1002;
	const LOGIN_FAIL_NONE  = 1003;
	const MAX_SEVERE_ROWS  = 300;
	const MAX_FAIL_ROWS    = 20000;
	const MAX_OK_ROWS      = 5000;
	const MAX_NEWIP_PAIRS  = 100;
	const MAX_ON_PAGE      = 100;
	const MAX_IN_EMAIL     = 20;
	const STALE_DAYS       = 7;
	const OPT_LOCK         = 'kontrolki_scan_lock';
	const OPT_COUNT        = 'kontrolki_count';
	const USUAL_IP_LOGINS  = 3; // Logins from one address before it counts as the account's usual address.

	/** Capabilities that let an account take over the site – the same list for roles and for capabilities granted to one account. */
	const RISKY_CAPS = array( 'manage_options', 'promote_users', 'create_users', 'edit_users', 'delete_users', 'install_plugins', 'activate_plugins', 'edit_plugins', 'delete_plugins', 'install_themes', 'switch_themes', 'edit_themes', 'update_core', 'unfiltered_upload' );

	/** Checks whose failure means the lights cannot be trusted – then the monitor answers KONTROLKI-ALARM. */
	const CRITICAL_CHECKS = array( 'admin', 'apppass', 'mu', 'opt', 'role' );

	/** Columns of the wsal_occurrences table used by the plugin (as of WP Activity Log 5.7.0). */
	const REQUIRED_COLUMNS = array( 'id', 'alert_id', 'created_on', 'client_ip', 'severity', 'user_agent', 'user_roles', 'username', 'user_id', 'object', 'event_type', 'post_id', 'post_type', 'post_status' );

	/** Metadata not repeated in the details (already shown above, or sensitive). */
	const SKIP_META = array( 'ClientIP', 'Severity', 'UserAgent', 'CurrentUserRoles', 'Username', 'CurrentUserID', 'Object', 'EventType', 'SessionID', 'PostID', 'PostType', 'PostStatus', 'Timestamp' );

	/* ---------------------------------------------------------------------
	 * Start
	 * ------------------------------------------------------------------- */

	public static function init() {
		if ( is_multisite() ) {
			// Not supported yet: in a network the account tables and the WP Activity Log are shared by all sites,
			// so the administrator of one site could see data of other sites. The plugin does nothing there.
			add_action( 'admin_notices', array( __CLASS__, 'multisite_notice' ) );
			add_action( 'network_admin_notices', array( __CLASS__, 'multisite_notice' ) );
			add_action( 'admin_init', array( __CLASS__, 'multisite_cleanup' ) );
			return;
		}
		add_action( 'admin_menu', array( __CLASS__, 'admin_menu' ), 99 );
		add_action( 'wp_dashboard_setup', array( __CLASS__, 'dashboard_setup' ) );
		add_action( 'admin_post_kontrolki_review', array( __CLASS__, 'handle_review' ) );
		add_action( 'admin_post_kontrolki_settings', array( __CLASS__, 'handle_settings' ) );
		add_action( 'admin_post_kontrolki_accept_version', array( __CLASS__, 'handle_accept_version' ) );
		add_action( 'admin_post_kontrolki_test_email', array( __CLASS__, 'handle_test_email' ) );
		add_action( 'admin_post_kontrolki_scan', array( __CLASS__, 'handle_scan' ) );
		add_action( 'admin_post_kontrolki_monitor_key', array( __CLASS__, 'handle_monitor_key' ) );
		add_action( 'admin_post_kontrolki_cert', array( __CLASS__, 'handle_cert' ) );
		add_action( 'wp_ajax_nopriv_kontrolki_status', array( __CLASS__, 'monitor_status' ) );
		add_action( 'wp_ajax_kontrolki_status', array( __CLASS__, 'monitor_status' ) );
		add_action( 'admin_notices', array( __CLASS__, 'admin_notices' ) );
		add_action( self::CRON_HOOK, array( __CLASS__, 'cron' ) );
		add_action( 'admin_init', array( __CLASS__, 'ensure_cron' ) );
		add_action( 'admin_init', array( __CLASS__, 'migrate_old' ), 1 );
		add_action( 'admin_init', array( __CLASS__, 'guard_old_copies' ), 2 );
		add_action( 'admin_init', array( __CLASS__, 'keep_email' ), 3 );
		add_action( 'admin_enqueue_scripts', array( __CLASS__, 'enqueue_assets' ) );
	}

	/** Multisite: only this notice, for network administrators. */
	public static function multisite_notice() {
		global $pagenow;
		// Only on the Plugins screen of the network or of a site, where the plugin can be deactivated.
		if ( ! current_user_can( 'manage_network_options' ) || 'plugins.php' !== $pagenow ) {
			return;
		}
		echo '<div class="notice notice-warning"><p><strong>' . esc_html__( 'Security indicators:', 'strona-dobra-kontrolki-bezpieczenstwa' ) . '</strong> ' . esc_html__( 'this plugin does not support WordPress Multisite yet, so on this network it does nothing – no checks, e-mails or monitor address. In a network the accounts and the WP Activity Log are shared by all sites, and the administrator of one site could see data of the others. Deactivate the plugin.', 'strona-dobra-kontrolki-bezpieczenstwa' ) . '</p></div>';
	}

	/** Multisite: removes the hourly job if an earlier version scheduled it. */
	public static function multisite_cleanup() {
		if ( wp_next_scheduled( self::CRON_HOOK ) ) {
			wp_clear_scheduled_hook( self::CRON_HOOK );
		}
	}

	/**
	 * The notification address is stored in the plugin's own settings. Without that it would follow the site
	 * administrator e-mail – and changing that address (a common step in a takeover) would also redirect the alerts.
	 */
	public static function keep_email() {
		$saved = get_option( self::OPT_SETTINGS, array() );
		if ( ! is_array( $saved ) || ! array_key_exists( 'email', $saved ) ) {
			$saved          = is_array( $saved ) ? $saved : array();
			$saved['email'] = (string) get_option( 'admin_email' );
			update_option( self::OPT_SETTINGS, $saved, false );
		}
	}

	/**
	 * Copies settings, the "reviewed" history and comparison baselines from the previous version (prefix wsal_lampki_).
	 * Copies only, deletes nothing: the old plugin removes its own options when it is deleted.
	 */
	public static function migrate_old() {
		if ( get_option( self::OPT_MIGRATED ) ) {
			return;
		}
		foreach ( self::OLD_OPTIONS as $old => $new ) {
			$value = get_option( $old, null );
			if ( null !== $value && false === get_option( $new, false ) ) {
				add_option( $new, $value, '', false );
			}
		}
		// The old version had its own hourly job – remove it if that plugin is no longer running.
		if ( ! class_exists( 'WSAL_Lampki' ) ) {
			wp_clear_scheduled_hook( 'wsal_lampki_hourly' );
		}
		add_option( self::OPT_MIGRATED, time(), '', false );
	}

	/* ---------------------------------------------------------------------
	 * Address for an external monitor (e.g. UptimeRobot keyword check).
	 * Off until an administrator turns it on. Answers only with the secret key, and only with one word:
	 * KONTROLKI-OK or KONTROLKI-ALARM. When the plugin is deactivated or deleted, or the site goes down,
	 * the word disappears and the monitor sends an alert. The plugin itself sends nothing anywhere.
	 * ------------------------------------------------------------------- */

	const MONITOR_OK    = 'KONTROLKI-OK';
	const MONITOR_ALARM = 'KONTROLKI-ALARM';

	private static function new_monitor_key() {
		return wp_generate_password( 32, false, false );
	}

	public static function monitor_url() {
		$settings = self::settings();
		if ( empty( $settings['monitor_on'] ) || '' === (string) $settings['monitor_key'] ) {
			return '';
		}
		return add_query_arg( array( 'action' => 'kontrolki_status', 'key' => rawurlencode( (string) $settings['monitor_key'] ) ), admin_url( 'admin-ajax.php' ) );
	}

	public static function monitor_status() {
		if ( ! defined( 'DONOTCACHEPAGE' ) ) {
			// Standard constant read by caching plugins (WP Super Cache, W3 Total Cache…) – it cannot have a prefix.
			define( 'DONOTCACHEPAGE', true ); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedConstantFound
		}
		nocache_headers();
		header( 'Content-Type: text/plain; charset=utf-8' );
		header( 'X-Robots-Tag: noindex, nofollow' );

		$settings = self::settings();
		// The key replaces login and nonce – the monitor does not log in to WordPress. It can come in the address
		// or, for monitors that can send headers (then it does not end up in server logs), in X-Kontrolki-Key.
		$key = isset( $_SERVER['HTTP_X_KONTROLKI_KEY'] ) ? sanitize_text_field( wp_unslash( $_SERVER['HTTP_X_KONTROLKI_KEY'] ) ) : '';
		if ( '' === $key ) {
			$key = isset( $_GET['key'] ) ? sanitize_text_field( wp_unslash( $_GET['key'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Recommended
		}
		if ( empty( $settings['monitor_on'] ) || '' === (string) $settings['monitor_key'] ) {
			status_header( 404 );
			echo 'off';
			exit;
		}
		if ( '' === $key || ! hash_equals( (string) $settings['monitor_key'], $key ) ) {
			status_header( 403 );
			echo 'forbidden';
			exit;
		}

		self::db_scan(); // Refreshes the database check if it is over an hour old (e.g. when WP-Cron is not running).
		$data = self::analyze();
		status_header( 200 );
		echo esc_html( self::alarm_count( $data ) ? self::MONITOR_ALARM : self::MONITOR_OK );
		exit;
	}

	/**
	 * What turns the monitor to KONTROLKI-ALARM: red lights, a red problem with the lights themselves (e.g. a failed
	 * or outdated check – then a green result would mean nothing) and red rows of the security status
	 * (no HTTPS, Wordfence firewall turned off).
	 */
	public static function alarm_count( array $data ) {
		$red = 0;
		foreach ( (array) $data['items'] as $item ) {
			$red += 'red' === $item['level'] ? 1 : 0;
		}
		foreach ( (array) $data['health'] as $p ) {
			$red += 'red' === $p[0] ? 1 : 0;
		}
		foreach ( self::status_rows( $data ) as $row ) {
			$red += ( 'red' === $row[1] && isset( $row[4] ) && in_array( $row[4], array( 'https', 'firewall' ), true ) ) ? 1 : 0;
		}
		return $red;
	}

	public static function handle_monitor_key() {
		self::guard( 'kontrolki_monitor_key' );
		$settings                = self::settings();
		$settings['monitor_key'] = self::new_monitor_key();
		update_option( self::OPT_SETTINGS, $settings, false );
		self::back( 'monitor_key' );
	}

	/**
	 * An older copy of this plugin in another folder (e.g. kontrolki-bezpieczenstwa from before the rename) uses the same
	 * settings. If someone deleted it on the Plugins screen, WordPress would run its uninstall routine and erase the shared settings.
	 * So we remove the uninstall entries of other copies – only entries with our class, never anyone else's. Deleting this
	 * copy itself still cleans up everything as it should.
	 */
	public static function guard_old_copies() {
		$mine      = plugin_basename( __FILE__ );
		$uninstall = get_option( 'uninstall_plugins', array() );
		if ( ! is_array( $uninstall ) ) {
			return;
		}
		$changed = false;
		foreach ( $uninstall as $file => $callback ) {
			if ( $file !== $mine && is_array( $callback ) && isset( $callback[0] ) && __CLASS__ === $callback[0] ) {
				unset( $uninstall[ $file ] );
				$changed = true;
			}
		}
		if ( $changed ) {
			update_option( 'uninstall_plugins', $uninstall );
		}
	}

	/** Another copy of this plugin installed alongside (usually the old one, in the previous folder). */
	private static function other_copy() {
		if ( ! function_exists( 'get_plugins' ) ) {
			return '';
		}
		$mine = plugin_basename( __FILE__ );
		foreach ( get_plugins() as $file => $plugin ) {
			if ( $file !== $mine && isset( $plugin['Name'] ) && false !== strpos( (string) $plugin['Name'], 'Kontrolki bezpieczeństwa' ) ) {
				return (string) $file;
			}
		}
		return '';
	}

	public static function activate() {
		if ( is_multisite() ) {
			return; // Not supported – see init().
		}
		self::migrate_old();
		self::guard_old_copies();
		self::keep_email();
		self::update_state(
			function ( $state ) {
				$state['last_cron'] = time();
				return $state;
			}
		);
		self::ensure_cron();
		// Store the database state right away as the baseline for comparisons.
		self::db_scan( true );
	}

	public static function deactivate() {
		wp_clear_scheduled_hook( self::CRON_HOOK );
		delete_transient( self::CACHE_KEY );
		delete_option( self::OPT_LOCK );
	}

	public static function uninstall() {
		wp_clear_scheduled_hook( self::CRON_HOOK );
		foreach ( array( self::OPT_SETTINGS, self::OPT_STATE, self::OPT_DBSCAN, self::OPT_MIGRATED, self::OPT_CERT, self::OPT_LOCK, self::OPT_COUNT ) as $option ) {
			delete_option( $option );
		}
		delete_transient( self::CACHE_KEY );
	}

	public static function ensure_cron() {
		if ( ! wp_next_scheduled( self::CRON_HOOK ) ) {
			wp_schedule_event( time() + 5 * MINUTE_IN_SECONDS, 'hourly', self::CRON_HOOK );
		}
	}

	/* ---------------------------------------------------------------------
	 * Settings and state
	 * ------------------------------------------------------------------- */

	private static function defaults() {
		return array(
			'email'          => get_option( 'admin_email' ), // Used only until keep_email() stores it in the settings.
			'email_yellow'   => 0,
			'email_details'  => 0,
			'window_days'    => 7,
			'fail_yellow'    => 5,
			'fail_before_ok' => 3,
			'newip_days'     => 30,
			'monitor_on'     => 0,
			'monitor_key'    => '',
			'cert_on'        => 0,
			'cert_domain'    => '',
			'cert_org'       => '',
		);
	}

	public static function settings() {
		$saved = get_option( self::OPT_SETTINGS, array() );
		return wp_parse_args( is_array( $saved ) ? $saved : array(), self::defaults() );
	}

	private static function state() {
		$saved = get_option( self::OPT_STATE, array() );
		return wp_parse_args(
			is_array( $saved ) ? $saved : array(),
			array(
				'reviewed'         => array(),
				'emailed'          => array(),
				'health_emailed'   => array(),
				'db_accepted'      => array(),
				'accepted_version' => self::TESTED_WSAL,
				'last_cron'        => 0,
			)
		);
	}

	private static function save_state( array $state ) {
		update_option( self::OPT_STATE, $state, false );
	}

	/**
	 * Changes the state on a fresh copy read just before saving. The hourly job, the database check and an administrator
	 * marking lights can run at the same time – this way one of them does not overwrite what another one has just saved.
	 */
	private static function update_state( callable $change ) {
		wp_cache_delete( self::OPT_STATE, 'options' );
		$state = $change( self::state() );
		if ( is_array( $state ) ) {
			self::save_state( $state );
		}
		return $state;
	}

	/* ---------------------------------------------------------------------
	 * Access to the WP Activity Log database
	 * ------------------------------------------------------------------- */

	/** The connection WP Activity Log uses (usually $wpdb), with $wpdb as a fallback. */
	private static function db() {
		if ( class_exists( '\WSAL\Entities\Occurrences_Entity' ) && method_exists( '\WSAL\Entities\Occurrences_Entity', 'get_connection' ) ) {
			try {
				$connection = \WSAL\Entities\Occurrences_Entity::get_connection();
				if ( $connection instanceof \wpdb ) {
					return $connection;
				}
			} catch ( \Throwable $e ) {
				// Stay with $wpdb.
			}
		}
		global $wpdb;
		return $wpdb;
	}

	private static function tables( $db ) {
		return array(
			'occ'  => $db->base_prefix . 'wsal_occurrences',
			'meta' => $db->base_prefix . 'wsal_metadata',
		);
	}

	private static function wsal_version() {
		return defined( 'WSAL_VERSION' ) ? (string) WSAL_VERSION : '';
	}

	/* ---------------------------------------------------------------------
	 * Self-check
	 * ------------------------------------------------------------------- */

	/**
	 * Returns a list of problems: array( level, code, text ). Level 'red' with codes
	 * inactive/no_table/schema means the lights cannot be calculated.
	 */
	private static function health( $db, array $t, array $state, array $settings ) {
		$problems = array();

		if ( '' === self::wsal_version() ) {
			$problems[] = array( 'info', 'inactive', __( 'WP Activity Log is not installed, so only the database, application password and file checks are shown. With WP Activity Log the lights also show logins, new accounts and changes to plugins or settings.', 'strona-dobra-kontrolki-bezpieczenstwa' ) );
			return $problems;
		}

		$found = $db->get_var( $db->prepare( 'SHOW TABLES LIKE %s', $db->esc_like( $t['occ'] ) ) );
		if ( $found !== $t['occ'] ) {
			$problems[] = array( 'red', 'no_table', /* translators: %s: database table name */ sprintf( __( 'Log table %s not found. WP Activity Log may have changed how it stores data, or it keeps logs in an external database.', 'strona-dobra-kontrolki-bezpieczenstwa' ), $t['occ'] ) );
			return $problems;
		}

		$columns = (array) $db->get_col( "SHOW COLUMNS FROM `{$t['occ']}`" );
		$missing = array_diff( self::REQUIRED_COLUMNS, $columns );
		if ( $missing ) {
			$problems[] = array( 'red', 'schema', /* translators: %s: list of column names */ sprintf( __( 'The log table is missing columns: %s. WP Activity Log changed how it stores data and the lights need an update.', 'strona-dobra-kontrolki-bezpieczenstwa' ), implode( ', ', $missing ) ) );
			return $problems;
		}

		if ( self::wsal_version() !== (string) $state['accepted_version'] ) {
			$problems[] = array( 'yellow', 'version', /* translators: %1$s: previous version, %2$s: current version */ sprintf( __( 'WP Activity Log changed its version from %1$s to %2$s. Check that the lights show fresh entries, and confirm below that everything works.', 'strona-dobra-kontrolki-bezpieczenstwa' ), $state['accepted_version'], self::wsal_version() ) );
		}

		$last = (float) $db->get_var( "SELECT MAX(created_on) FROM `{$t['occ']}`" );
		if ( $last <= 0 ) {
			$problems[] = array( 'yellow', 'empty', __( 'There are no entries in the logs yet.', 'strona-dobra-kontrolki-bezpieczenstwa' ) );
		} elseif ( time() - $last > self::STALE_DAYS * DAY_IN_SECONDS ) {
			$problems[] = array( 'yellow', 'stale', /* translators: %s: time span, e.g. 3 days */ sprintf( __( 'The last log entry appeared %s ago. On a quiet site this can be normal, but check that WP Activity Log still records events.', 'strona-dobra-kontrolki-bezpieczenstwa' ), human_time_diff( (int) $last ) ) );
		}

		return $problems;
	}

	/**
	 * Problems with the database check and the hourly job – independent of WP Activity Log and of the e-mail setting.
	 * A failed key check (accounts, application passwords, files, settings, roles) is red: the lights may be incomplete,
	 * so the summary is not green and the monitor answers KONTROLKI-ALARM.
	 */
	private static function scan_health( $scan, array $state ) {
		$problems = array();
		if ( ! is_array( $scan ) ) {
			return array( array( 'red', 'scan_none', __( 'The database check has not run, so the lights from it are missing. Open the plugin page or click “Check the database now”.', 'strona-dobra-kontrolki-bezpieczenstwa' ) ) );
		}
		$labels = array();
		foreach ( (array) $scan['checks'] as $check ) {
			if ( ! empty( $check['error'] ) ) {
				$labels[ ! empty( $check['critical'] ) ? 'critical' : 'other' ][] = $check['label'];
			}
		}
		if ( ! empty( $labels['critical'] ) ) {
			$problems[] = array( 'red', 'scan_error', /* translators: %s: list of checks */ sprintf( __( 'Part of the database check failed: %s. The plugin shows the results of the last successful check for it, so they may be out of date – details in the “Database check” section.', 'strona-dobra-kontrolki-bezpieczenstwa' ), implode( '; ', $labels['critical'] ) ) );
		}
		if ( ! empty( $labels['other'] ) ) {
			$problems[] = array( 'yellow', 'scan_error_minor', /* translators: %s: list of checks */ sprintf( __( 'Some database queries returned an error: %s. Details in the “Database check” section.', 'strona-dobra-kontrolki-bezpieczenstwa' ), implode( '; ', $labels['other'] ) ) );
		}
		$partial = array();
		foreach ( (array) $scan['checks'] as $check ) {
			if ( ! empty( $check['partial'] ) && empty( $check['error'] ) ) {
				$partial[] = $check['label'];
			}
		}
		if ( $partial ) {
			$problems[] = array( 'yellow', 'scan_partial', /* translators: %s: list of checks */ sprintf( __( 'Not everything could be checked in one go (very many records): %s. The lights cover only the checked part – details in the “Database check” section.', 'strona-dobra-kontrolki-bezpieczenstwa' ), implode( '; ', $partial ) ) );
		}
		$age = time() - (int) $scan['time'];
		// The page, the widget and the monitor refresh an older check by themselves – so an old one means it cannot run.
		if ( $age > 3 * HOUR_IN_SECONDS ) {
			$problems[] = array( 'red', 'scan_old', /* translators: %s: time span */ sprintf( __( 'The database was last checked %s ago, so the lights may be out of date. Click “Check the database now”; if the time does not change, the check cannot finish – see the debug log or ask your hosting company.', 'strona-dobra-kontrolki-bezpieczenstwa' ), human_time_diff( (int) $scan['time'] ) ) );
		} elseif ( $state['last_cron'] && time() - (int) $state['last_cron'] > 3 * HOUR_IN_SECONDS ) {
			$problems[] = array( 'yellow', 'cron', /* translators: %s: time span, e.g. 5 hours */ sprintf( __( 'The automatic check last ran %s ago. WP-Cron runs on site visits, so with little traffic the lights and e-mails may come late.', 'strona-dobra-kontrolki-bezpieczenstwa' ), human_time_diff( (int) $state['last_cron'] ) ) );
		}
		return $problems;
	}

	private static function blocking_problem( array $health ) {
		foreach ( $health as $p ) {
			if ( in_array( $p[1], array( 'inactive', 'no_table', 'schema' ), true ) ) {
				return true;
			}
		}
		return false;
	}

	/* ---------------------------------------------------------------------
	 * Log analysis
	 * ------------------------------------------------------------------- */

	public static function analyze( $force = false ) {
		if ( ! $force ) {
			$cached = get_transient( self::CACHE_KEY );
			if ( is_array( $cached ) && isset( $cached['items'] ) && ( isset( $cached['locale'] ) ? $cached['locale'] : '' ) === determine_locale() ) {
				return $cached;
			}
		}

		$db       = self::db();
		$t        = self::tables( $db );
		$settings = self::settings();
		$state    = self::state();
		$since    = time() - max( 1, (int) $settings['window_days'] ) * DAY_IN_SECONDS;

		$result = array(
			'items'     => array(),
			'health'    => array_merge( self::health( $db, $t, $state, $settings ), self::cert_health( $settings ) ),
			'noise'     => array( 'count' => 0, 'ips' => 0 ),
			'truncated' => false,
			'partial'   => array(),
			'days'      => (int) $settings['window_days'],
			'generated' => time(),
			'locale'    => determine_locale(),
			'usual_ips' => array(),
		);

		$items = array();
		if ( ! self::blocking_problem( $result['health'] ) ) {
			global $EZSQL_ERROR;
			$errors_before = is_array( $EZSQL_ERROR ) ? count( $EZSQL_ERROR ) : 0;
			$db->last_error = '';
			// The newest successful logins (one more than the limit, to know whether there were more).
			$ok_logins = $db->get_results(
				$db->prepare(
					"SELECT id, created_on, client_ip, username, user_id, user_roles, user_agent FROM `{$t['occ']}` WHERE created_on >= %f AND alert_id = %d ORDER BY created_on DESC, id DESC LIMIT %d",
					$since,
					self::LOGIN_OK,
					self::MAX_OK_ROWS + 1
				),
				ARRAY_A
			);
			$ok_logins = is_array( $ok_logins ) ? $ok_logins : array();
			if ( count( $ok_logins ) > self::MAX_OK_ROWS ) {
				$ok_logins           = array_slice( $ok_logins, 0, self::MAX_OK_ROWS );
				$result['partial'][] = /* translators: %d: number of log entries */ sprintf( __( 'successful logins (the newest %d were analyzed)', 'strona-dobra-kontrolki-bezpieczenstwa' ), self::MAX_OK_ROWS );
			}
			$ok_logins = array_reverse( $ok_logins ); // Oldest first – the rules below rely on that.

			// The address each account logged in from most often – for the summary. It counts only after a few logins.
			$ip_count = array();
			foreach ( $ok_logins as $ok ) {
				$uid = (int) $ok['user_id'];
				$ip  = (string) $ok['client_ip'];
				$ip_count[ $uid ][ $ip ] = ( isset( $ip_count[ $uid ][ $ip ] ) ? $ip_count[ $uid ][ $ip ] : 0 ) + 1;
			}
			foreach ( $ip_count as $uid => $ips ) {
				arsort( $ips );
				if ( reset( $ips ) >= self::USUAL_IP_LOGINS ) {
					$result['usual_ips'][ $uid ] = (string) key( $ips );
				}
			}

			$items = array_merge(
				self::rule_severity( $db, $t, $since, $result ),
				self::rule_failed_logins( $db, $t, $since, $settings, $state, $ok_logins, $result ),
				self::rule_new_admin_ip( $db, $t, $settings, $ok_logins, $result )
			);

			// Every error from the queries above (one query can clear the error of the previous one in last_error).
			$errors = array();
			foreach ( array_slice( is_array( $EZSQL_ERROR ) ? $EZSQL_ERROR : array(), $errors_before ) as $e ) {
				$errors[] = $e['error_str'];
			}
			if ( '' !== $db->last_error ) {
				$errors[] = $db->last_error;
			}
			if ( $errors ) {
				$result['health'][] = array( 'red', 'db_error', /* translators: %s: database error message */ sprintf( __( 'Error reading logs from the database: %s', 'strona-dobra-kontrolki-bezpieczenstwa' ), implode( ' | ', array_unique( $errors ) ) ) );
			}
			if ( $result['truncated'] ) {
				$result['partial'][] = /* translators: %d: number of log entries */ sprintf( __( 'failed logins (the newest %d were analyzed)', 'strona-dobra-kontrolki-bezpieczenstwa' ), self::MAX_FAIL_ROWS );
			}
			if ( $result['partial'] ) {
				$result['health'][] = array( 'yellow', 'log_partial', /* translators: %s: list of what was analyzed only in part */ sprintf( __( 'There were very many entries in the logs, so only part was analyzed: %s.', 'strona-dobra-kontrolki-bezpieczenstwa' ), implode( '; ', $result['partial'] ) ) );
			}
		}

		// Database check results (calculated hourly) – they work without WP Activity Log too.
		$scan = get_option( self::OPT_DBSCAN );
		if ( ! is_array( $scan ) || ! isset( $scan['version'] ) || self::VERSION !== $scan['version'] || ( isset( $scan['locale'] ) ? $scan['locale'] : '' ) !== determine_locale() ) {
			$scan  = self::db_scan( true ); // Old results may come from other rules (after an update) or be in another language.
			$state = self::state(); // The check may have changed what is accepted (baselines, after an update).
		}
		$result['health'] = array_merge( $result['health'], self::scan_health( $scan, $state ) );
		$result['scan']   = is_array( $scan ) ? array_diff_key( $scan, array( 'findings' => 1, 'inventory' => 1 ) ) : null;
		if ( is_array( $scan ) && ! empty( $scan['findings'] ) ) {
			$accepted = (array) $state['db_accepted'];
			foreach ( (array) $scan['findings'] as $finding ) {
				if ( isset( $accepted[ $finding['acc'] ]['fp'] ) && $accepted[ $finding['acc'] ]['fp'] === $finding['fp'] ) {
					continue;
				}
				$items[] = $finding;
			}
		}

		$reviewed = (array) $state['reviewed'];
		$items    = array_values(
			array_filter(
				$items,
				function ( $item ) use ( $reviewed ) {
					return empty( $reviewed[ $item['key'] ] );
				}
			)
		);
		usort(
			$items,
			function ( $a, $b ) {
				if ( $a['level'] !== $b['level'] ) {
					return 'red' === $a['level'] ? -1 : 1;
				}
				$group = self::sort_group( $a ) <=> self::sort_group( $b );
				return 0 !== $group ? $group : $b['time'] <=> $a['time'];
			}
		);
		$result['items'] = $items;

		set_transient( self::CACHE_KEY, $result, 2 * MINUTE_IN_SECONDS );
		// The number for the menu badge – the menu reads it on every admin screen without recalculating the lights.
		if ( (int) get_option( self::OPT_COUNT, -1 ) !== count( $items ) ) {
			update_option( self::OPT_COUNT, count( $items ), false );
		}
		return $result;
	}

	/**
	 * Order within a colour: accounts, settings and the database first (few of them, and the most important),
	 * then log events, and code in content last (there can be a lot of it).
	 */
	private static function sort_group( array $item ) {
		$check = isset( $item['check'] ) ? $item['check'] : '';
		if ( '' === $check ) {
			return 1;
		}
		return in_array( $check, array( 'post', 'comment', 'option' ), true ) ? 2 : 0;
	}

	/** Events that WP Activity Log rated as critical (500) or high (400). */
	private static function rule_severity( $db, array $t, $since, array &$result ) {
		$rows = $db->get_results(
			$db->prepare(
				"SELECT * FROM `{$t['occ']}` WHERE created_on >= %f AND CAST(severity AS UNSIGNED) >= 400 ORDER BY created_on DESC, id DESC LIMIT %d",
				$since,
				self::MAX_SEVERE_ROWS + 1
			),
			ARRAY_A
		);
		if ( is_array( $rows ) && count( $rows ) > self::MAX_SEVERE_ROWS ) {
			$rows                = array_slice( $rows, 0, self::MAX_SEVERE_ROWS );
			$result['partial'][] = /* translators: %d: number of log entries */ sprintf( __( 'critical and high events (the newest %d are shown)', 'strona-dobra-kontrolki-bezpieczenstwa' ), self::MAX_SEVERE_ROWS );
		}

		$items = array();
		foreach ( (array) $rows as $row ) {
			$critical = (int) $row['severity'] >= 500;
			$items[]  = array(
				'key'   => 'o:' . (int) $row['id'],
				'level' => $critical ? 'red' : 'yellow',
				'rule'  => $critical ? __( 'Event of critical severity', 'strona-dobra-kontrolki-bezpieczenstwa' ) : __( 'Event of high severity', 'strona-dobra-kontrolki-bezpieczenstwa' ),
				'title' => self::alert_title( (int) $row['alert_id'] ),
				'time'  => (float) $row['created_on'],
				'ip'    => (string) $row['client_ip'],
				'user'  => self::user_label( $row ),
				'ids'   => array( (int) $row['id'] ),
				'row'   => $row,
				'extra' => array(),
			);
		}
		return $items;
	}

	/**
	 * Failed logins grouped by IP address.
	 * Red: a successful login from an IP that earlier had at least N failed attempts.
	 * Yellow: at least N failed attempts on an EXISTING account from one IP.
	 * The rest (mostly bots guessing non-existent logins) goes to the "background noise".
	 *
	 * Marking a yellow light as reviewed hides those attempts only from the yellow light: a later successful login
	 * from that IP still turns on the red one. Marking the red one as reviewed means "it was me" – attempts before it
	 * no longer count at all.
	 */
	private static function rule_failed_logins( $db, array $t, $since, array $settings, array $state, array $ok_logins, array &$result ) {
		$rows = $db->get_results(
			$db->prepare(
				"SELECT id, alert_id, created_on, client_ip, username FROM `{$t['occ']}` WHERE created_on >= %f AND alert_id IN (%d, %d) ORDER BY created_on DESC, id DESC LIMIT %d",
				$since,
				self::LOGIN_FAIL_KNOWN,
				self::LOGIN_FAIL_NONE,
				self::MAX_FAIL_ROWS
			),
			ARRAY_A
		);
		$rows = is_array( $rows ) ? $rows : array();
		if ( count( $rows ) >= self::MAX_FAIL_ROWS ) {
			$result['truncated'] = true;
		}

		$groups = array();
		foreach ( $rows as $r ) {
			$ip     = (string) $r['client_ip'];
			$time   = (float) $r['created_on'];
			$red_at = isset( $state['reviewed'][ 'fail|' . $ip ] ) ? (float) $state['reviewed'][ 'fail|' . $ip ] : 0;
			if ( $time <= $red_at ) {
				continue;
			}
			if ( ! isset( $groups[ $ip ] ) ) {
				$yellow_at     = isset( $state['reviewed'][ 'failw|' . $ip ] ) ? (float) $state['reviewed'][ 'failw|' . $ip ] : 0;
				$groups[ $ip ] = array( 'known' => 0, 'unknown' => 0, 'known_new' => 0, 'times' => array(), 'users' => array(), 'ids' => array(), 'last_id' => 0, 'last_new_id' => 0, 'first' => $time, 'last' => $time, 'red_at' => $red_at, 'yellow_at' => max( $red_at, $yellow_at ) );
			}
			$g     = &$groups[ $ip ];
			$known = self::LOGIN_FAIL_KNOWN === (int) $r['alert_id'];
			if ( $known ) {
				++$g['known'];
				if ( '' !== (string) $r['username'] ) {
					$g['users'][ (string) $r['username'] ] = true;
				}
			} else {
				++$g['unknown'];
			}
			if ( $time > $g['yellow_at'] ) {
				$g['known_new']  += $known ? 1 : 0;
				$g['last_new_id'] = max( $g['last_new_id'], (int) $r['id'] );
			}
			$g['times'][] = $time;
			$g['first']   = min( $g['first'], $time );
			$g['last']    = max( $g['last'], $time );
			$g['last_id'] = max( $g['last_id'], (int) $r['id'] );
			if ( count( $g['ids'] ) < 30 ) {
				$g['ids'][] = (int) $r['id'];
			}
			unset( $g );
		}

		// Successful logins by address (oldest first), so each group looks only at its own.
		$ok_by_ip = array();
		foreach ( $ok_logins as $ok ) {
			$ok_by_ip[ (string) $ok['client_ip'] ][] = $ok;
		}

		$items = array();
		foreach ( $groups as $ip => $g ) {
			$total = $g['known'] + $g['unknown'];

			// The last successful login from this IP that followed >= N failed attempts.
			$success = null;
			$before  = 0;
			$times   = $g['times'];
			sort( $times );
			$n_times = count( $times );
			$pointer = 0;
			foreach ( isset( $ok_by_ip[ (string) $ip ] ) ? $ok_by_ip[ (string) $ip ] : array() as $ok ) {
				$ok_time = (float) $ok['created_on'];
				if ( $ok_time <= $g['red_at'] ) {
					continue;
				}
				while ( $pointer < $n_times && $times[ $pointer ] < $ok_time ) {
					++$pointer;
				}
				if ( $pointer >= (int) $settings['fail_before_ok'] ) {
					$success = $ok;
					$before  = $pointer;
				}
			}

			$users = implode( ', ', array_keys( $g['users'] ) );
			$extra = array(
				/* translators: %1$d: all attempts, %2$d: on existing accounts, %3$d: on non-existent accounts */ sprintf( __( 'Failed attempts from this IP: %1$d (on existing accounts: %2$d, on non-existent ones: %3$d)', 'strona-dobra-kontrolki-bezpieczenstwa' ), $total, $g['known'], $g['unknown'] ),
				/* translators: %1$s: first attempt time, %2$s: last attempt time */ sprintf( __( 'Period of attempts: %1$s – %2$s', 'strona-dobra-kontrolki-bezpieczenstwa' ), self::fmt_time( $g['first'] ), self::fmt_time( $g['last'] ) ),
			);
			if ( '' !== $users ) {
				$extra[] = /* translators: %s: list of user names */ sprintf( __( 'Accounts someone tried to log in to: %s', 'strona-dobra-kontrolki-bezpieczenstwa' ), $users );
			}

			if ( $success ) {
				$extra[] = /* translators: %1$s: time, %2$s: user, %3$d: log entry ID */ sprintf( __( 'Successful login: %1$s as %2$s (entry ID %3$d)', 'strona-dobra-kontrolki-bezpieczenstwa' ), self::fmt_time( (float) $success['created_on'] ), self::user_label( $success ), (int) $success['id'] );
				$items[] = array(
					// The key depends on the failed attempts, not on the login – another login after the same attempts will not send a second e-mail.
					'key'   => 'fail|' . $ip . '|' . $g['last_id'],
					'level' => 'red',
					'rule'  => __( 'Successful login after a series of failed attempts from the same IP address', 'strona-dobra-kontrolki-bezpieczenstwa' ),
					'title' => /* translators: %1$d: number of failed attempts, %2$s: user */ sprintf( _n( '%1$d failed attempt, then a successful login as %2$s', '%1$d failed attempts, then a successful login as %2$s', $before, 'strona-dobra-kontrolki-bezpieczenstwa' ), $before, self::user_label( $success ) ),
					'time'  => max( $g['last'], (float) $success['created_on'] ),
					'fails' => $before,
					'ip'    => (string) $ip,
					'user'  => self::user_label( $success ),
					'ids'   => array_merge( array( (int) $success['id'] ), $g['ids'] ),
					'row'   => null,
					'extra' => $extra,
				);
			} elseif ( $g['known_new'] >= (int) $settings['fail_yellow'] ) {
				$items[] = array(
					'key'   => 'failw|' . $ip . '|' . $g['last_new_id'],
					'level' => 'yellow',
					'rule'  => __( 'Many failed logins to an existing account from one IP address', 'strona-dobra-kontrolki-bezpieczenstwa' ),
					'title' => /* translators: %1$d: number of failed logins, %2$s: user names */ sprintf( _n( '%1$d failed login to account: %2$s', '%1$d failed logins to account: %2$s', $g['known_new'], 'strona-dobra-kontrolki-bezpieczenstwa' ), $g['known_new'], '' !== $users ? $users : '?' ),
					'time'  => $g['last'],
					'ip'    => (string) $ip,
					'user'  => $users,
					'ids'   => $g['ids'],
					'row'   => null,
					'extra' => $extra,
				);
			} elseif ( $g['last'] > $g['yellow_at'] ) {
				$result['noise']['count'] += $total;
				++$result['noise']['ips'];
			}
		}
		return $items;
	}

	/** An administrator logged in from an IP address not used in the last N days. */
	private static function rule_new_admin_ip( $db, array $t, array $settings, array $ok_logins, array &$result ) {
		$pairs = array();
		$last  = array();
		foreach ( $ok_logins as $ok ) {
			if ( false === strpos( (string) $ok['user_roles'], 'administrator' ) || empty( $ok['user_id'] ) ) {
				continue;
			}
			$pair_key = (int) $ok['user_id'] . '|' . (string) $ok['client_ip'];
			if ( ! isset( $pairs[ $pair_key ] ) ) {
				$pairs[ $pair_key ] = $ok; // Ascending by time, so this is the first login in the window.
			}
			$last[ $pair_key ] = (float) $ok['created_on'];
		}
		// The most recently used pairs first – if there are very many, the old ones are the ones left out.
		uksort(
			$pairs,
			function ( $a, $b ) use ( $last ) {
				return $last[ $b ] <=> $last[ $a ];
			}
		);
		if ( count( $pairs ) > self::MAX_NEWIP_PAIRS ) {
			$result['partial'][] = /* translators: %d: number of account and address pairs */ sprintf( __( 'administrator logins from new addresses (the %d most recently used account and address pairs were checked)', 'strona-dobra-kontrolki-bezpieczenstwa' ), self::MAX_NEWIP_PAIRS );
		}

		$new     = array();
		$checked = 0;
		$days    = max( 1, (int) $settings['newip_days'] );
		foreach ( $pairs as $pair_key => $ok ) {
			if ( ++$checked > self::MAX_NEWIP_PAIRS ) {
				break;
			}
			$first = (float) $ok['created_on'];
			$seen  = $db->get_var(
				$db->prepare(
					"SELECT id FROM `{$t['occ']}` WHERE alert_id = %d AND user_id = %d AND client_ip = %s AND created_on < %f AND created_on >= %f LIMIT 1",
					self::LOGIN_OK,
					(int) $ok['user_id'],
					(string) $ok['client_ip'],
					$first,
					$first - $days * DAY_IN_SECONDS
				)
			);
			if ( ! $seen ) {
				$new[ $pair_key ] = $ok;
			}
		}

		// How to recognize yourself without knowing addresses: date, browser and system, number of logins.
		$by    = array(); // uid => ip => [recognized browser => count]
		$count = array(); // uid|ip => number of successful logins in the window
		foreach ( $ok_logins as $ok ) {
			$uid                = (int) $ok['user_id'];
			$ip                 = (string) $ok['client_ip'];
			$pair_key           = $uid . '|' . $ip;
			$count[ $pair_key ] = ( isset( $count[ $pair_key ] ) ? $count[ $pair_key ] : 0 ) + 1;
			$label              = self::browser_label( isset( $ok['user_agent'] ) ? $ok['user_agent'] : '' );
			if ( self::known_browser( $label ) ) {
				$by[ $uid ][ $ip ][ $label ] = ( isset( $by[ $uid ][ $ip ][ $label ] ) ? $by[ $uid ][ $ip ][ $label ] : 0 ) + 1;
			}
		}

		$items = array();
		foreach ( $new as $pair_key => $ok ) {
			$uid      = (int) $ok['user_id'];
			$browser  = self::browser_label( isset( $ok['user_agent'] ) ? $ok['user_agent'] : '' );
			$usual    = array(); // browsers this account used from other addresses
			foreach ( ( isset( $by[ $uid ] ) ? $by[ $uid ] : array() ) as $ip => $labels ) {
				if ( (string) $ok['client_ip'] === (string) $ip ) {
					continue;
				}
				foreach ( $labels as $label => $n ) {
					$usual[ $label ] = ( isset( $usual[ $label ] ) ? $usual[ $label ] : 0 ) + $n;
				}
			}
			$habitual = '';
			if ( $usual ) {
				arsort( $usual );
				$habitual = (string) key( $usual );
			}
			$known = self::known_browser( $browser );
			$same  = $known && '' !== $habitual && $habitual === $browser;
			$times = isset( $count[ $pair_key ] ) ? (int) $count[ $pair_key ] : 1;
			$extra = array(
				( '' === $habitual || ! $known )
					? /* translators: %s: browser and operating system, e.g. Chrome on Windows */ sprintf( __( 'Browser and system: %s.', 'strona-dobra-kontrolki-bezpieczenstwa' ), $browser )
					: ( $same
						? /* translators: %s: browser and operating system */ sprintf( __( 'Browser and system: %s – the same as in this account\'s usual logins.', 'strona-dobra-kontrolki-bezpieczenstwa' ), $browser )
						: /* translators: %1$s: browser and system of this login, %2$s: the usual browser and system */ sprintf( __( 'Browser and system: %1$s – different than usual (usually: %2$s).', 'strona-dobra-kontrolki-bezpieczenstwa' ), $browser, $habitual ) ),
				/* translators: %d: number of logins */ sprintf( __( 'Successful logins from this address in recent days: %d.', 'strona-dobra-kontrolki-bezpieczenstwa' ), $times ),
				__( 'Who owns the address (e.g. a work network, a mobile operator): Wordfence → Tools → Whois.', 'strona-dobra-kontrolki-bezpieczenstwa' ),
				__( 'If it was you (e.g. a new network, a phone, working somewhere else), mark it as reviewed – this address will not light up again.', 'strona-dobra-kontrolki-bezpieczenstwa' ),
			);
			$items[] = array(
				'key'     => 'newip|' . $pair_key,
				'level'   => 'yellow',
				'rule'    => __( 'Administrator login from a new IP address', 'strona-dobra-kontrolki-bezpieczenstwa' ),
				'title'   => /* translators: %1$s: user, %2$d: number of days */ sprintf( __( '%1$s logged in from an IP address that has not appeared in the logs for %2$d days', 'strona-dobra-kontrolki-bezpieczenstwa' ), self::user_label( $ok ), $days ),
				'time'    => (float) $ok['created_on'],
				'ip'      => (string) $ok['client_ip'],
				'user'    => self::user_label( $ok ),
				'ids'     => array( (int) $ok['id'] ),
				'row'     => null,
				'extra'   => $extra,
				'browser' => $browser,
				'same_ua' => $same,
				'when'    => wp_date( 'j M, H:i', (int) $ok['created_on'] ),
			);
		}
		return $items;
	}

	private static function known_browser( $label ) {
		foreach ( array( __( 'unknown browser', 'strona-dobra-kontrolki-bezpieczenstwa' ), __( 'a program or script, not a regular browser', 'strona-dobra-kontrolki-bezpieczenstwa' ), __( 'unrecognized browser', 'strona-dobra-kontrolki-bezpieczenstwa' ) ) as $unknown ) {
			if ( 0 === strpos( (string) $label, $unknown ) ) {
				return false;
			}
		}
		return true;
	}

	/** "Chrome on Windows", "Safari on iPhone" – browser and system in plain words. */
	private static function browser_label( $ua ) {
		$ua = (string) $ua;
		if ( '' === trim( $ua ) ) {
			return __( 'unknown browser', 'strona-dobra-kontrolki-bezpieczenstwa' );
		}
		if ( preg_match( '/curl|wget|python|go-http|java\/|libwww|okhttp|httpclient|axios|node-fetch|postman|bot|spider|crawl/i', $ua ) ) {
			return __( 'a program or script, not a regular browser', 'strona-dobra-kontrolki-bezpieczenstwa' );
		}
		$browser = __( 'unrecognized browser', 'strona-dobra-kontrolki-bezpieczenstwa' );
		foreach ( array( 'Edg/' => 'Edge', 'OPR/' => 'Opera', 'SamsungBrowser' => 'Samsung Internet', 'Firefox/' => 'Firefox', 'FxiOS' => 'Firefox', 'CriOS' => 'Chrome', 'Chrome/' => 'Chrome', 'Safari/' => 'Safari' ) as $needle => $name ) {
			if ( false !== strpos( $ua, $needle ) ) {
				$browser = $name;
				break;
			}
		}
		$system = '';
		foreach ( array( 'iPhone' => __( 'on iPhone', 'strona-dobra-kontrolki-bezpieczenstwa' ), 'iPad' => __( 'on iPad', 'strona-dobra-kontrolki-bezpieczenstwa' ), 'Android' => __( 'on Android', 'strona-dobra-kontrolki-bezpieczenstwa' ), 'Windows' => __( 'on Windows', 'strona-dobra-kontrolki-bezpieczenstwa' ), 'Mac OS X' => __( 'on Mac', 'strona-dobra-kontrolki-bezpieczenstwa' ), 'CrOS' => __( 'on Chromebook', 'strona-dobra-kontrolki-bezpieczenstwa' ), 'Linux' => __( 'on Linux', 'strona-dobra-kontrolki-bezpieczenstwa' ) ) as $needle => $name ) {
			if ( false !== strpos( $ua, $needle ) ) {
				$system = $name;
				break;
			}
		}
		return trim( $browser . ' ' . $system );
	}

	/* ---------------------------------------------------------------------
	 * Database check
	 *
	 * Hourly (WP-Cron) and on demand. The result is stored in the kontrolki_dbscan option,
	 * and analyze() turns it into lights. Everything only reads the database.
	 * ------------------------------------------------------------------- */

	/** WP Activity Log events that explain a change of a given setting. */
	/** WP Activity Log events about database tables (created, changed, deleted by a plugin, a theme or something else). */
	const TABLE_EVENT_IDS = array( 5010, 5011, 5012, 5013, 5014, 5015, 5016, 5017, 5018, 5022, 5023, 5024 );

	/** Code patterns: red = obfuscated code, typical for malware; yellow = scripts and embeds. */
	private static function code_patterns() {
		return array(
			'red'    => array(
				'eval('                    => '/\beval\s*\(/i',
				'base64_decode('           => '/\bbase64_decode\s*\(/i',
				'gzinflate/str_rot13('     => '/\b(?:gzinflate|gzuncompress|str_rot13)\s*\(/i',
				'String.fromCharCode('     => '/String\.fromCharCode\s*\(/i',
				'document.write(unescape(' => '/document\.write\s*\(\s*unescape/i',
				'atob('                    => '/\batob\s*\(/i',
				'<?php'                    => '/<\?php/i',
				__( 'long \\x.. sequence', 'strona-dobra-kontrolki-bezpieczenstwa' ) => '/(?:\\\\x[0-9a-f]{2}){8,}/i',
			),
			'yellow' => array(
				'<script'              => '#<script\b(?![^>]*\bsrc=["\']?(?:https?:)?//(?:[a-z0-9-]+\.)*(?:' . self::trusted_hosts( 'script' ) . ')[/:"\'?\s>])[^>]*>#i',
				__( '<iframe (external)', 'strona-dobra-kontrolki-bezpieczenstwa' ) => '#<iframe\b(?![^>]*\bsrc=["\']?(?:https?:)?//(?:[a-z0-9-]+\.)*(?:' . self::trusted_hosts( 'iframe' ) . ')[/:"\'?\s>])[^>]*>#i',
				'javascript:'          => '/javascript\s*:/i',
				__( 'on…= attribute', 'strona-dobra-kontrolki-bezpieczenstwa' ) => '/<[^>]+\son(?:error|load|mouseover)\s*=/i',
			),
		);
	}

	/**
	 * Trusted embed addresses: the site's own domain and popular services (videos, maps, forms, social media posts).
	 * Embeds from these addresses do not light up – scripts and frames from elsewhere still do.
	 */
	private static function trusted_hosts( $kind ) {
		static $own = null;
		if ( null === $own ) {
			$own = array();
			foreach ( array( home_url(), site_url() ) as $url ) {
				$host = wp_parse_url( $url, PHP_URL_HOST );
				if ( $host ) {
					$own[] = preg_quote( preg_replace( '/^www\./i', '', strtolower( $host ) ), '#' );
				}
			}
		}
		$hosts = 'script' === $kind
			? array( 'platform\.twitter\.com', 'instagram\.com', 'connect\.facebook\.net', 'tiktok\.com' )
			: array( 'youtube\.com', 'youtube-nocookie\.com', 'vimeo\.com', 'google\.com', 'forms\.office\.com', 'spotify\.com', 'soundcloud\.com', 'facebook\.com', 'instagram\.com', 'twitter\.com', 'x\.com' );
		return implode( '|', array_unique( array_merge( $own, $hosts ) ) );
	}

	/**
	 * Words for the preliminary LIKE filter (a quick narrowing; the patterns above do the exact check).
	 * Without "(", "=" and ":" where the patterns allow spaces before them (e.g. "eval (", "onerror =").
	 */
	private static function code_like_terms() {
		return array( '<script', '<iframe', 'eval(', 'eval (', 'base64_decode', 'fromcharcode', 'atob(', 'atob (', '<?php', 'javascript', 'onerror', 'onload', 'onmouseover', 'gzinflate', 'gzuncompress', 'str_rot13', 'unescape', '\\x' );
	}

	/** A "column contains one of these words" condition with value placeholders – for use in $wpdb->prepare(). */
	private static function like_placeholders( $column, array $terms ) {
		return '(' . implode( ' OR ', array_fill( 0, count( $terms ), $column . ' LIKE %s' ) ) . ')';
	}

	private static function like_values( array $terms ) {
		global $wpdb;
		$values = array();
		foreach ( $terms as $term ) {
			$values[] = '%' . $wpdb->esc_like( $term ) . '%';
		}
		return $values;
	}

	/** Looks for patterns in text. Returns null or the level, labels, snippets and fingerprint of the code found. */
	private static function code_matches( $text ) {
		$text  = (string) $text;
		$level = '';
		$found = array();
		$snips  = array();
		$print  = array();
		$legacy = array();
		foreach ( self::code_patterns() as $pattern_level => $patterns ) {
			foreach ( $patterns as $label => $regex ) {
				if ( ! preg_match_all( $regex, $text, $m, PREG_OFFSET_CAPTURE ) ) {
					continue;
				}
				if ( '' === $level ) {
					$level = $pattern_level; // Red patterns are checked first, so they win.
				}
				$found[] = $label;
				foreach ( $m[0] as $n => $hit ) {
					$print[]  = md5( self::code_block( $text, $hit[1] ) );
					$legacy[] = self::cut( $text, $hit[1], 150 );
					if ( $n < 2 && count( $snips ) < 4 ) {
						$snips[] = '…' . trim( preg_replace( '/\s+/u', ' ', self::redact( self::cut( $text, max( 0, $hit[1] - 60 ), 200 ) ) ) ) . '…';
					}
				}
			}
		}
		if ( '' === $level ) {
			return null;
		}
		sort( $print );
		sort( $legacy );
		return array(
			'level'    => $level,
			'labels'   => $found,
			'snippets' => $snips,
			'print'    => md5( implode( "\n", $print ) ),
			'legacy'   => md5( implode( "\n", $legacy ) ), // The fingerprint of version 1.7 – to carry over what was already reviewed.
		);
	}

	/**
	 * The whole piece of code a pattern was found in – for the fingerprint, so that a change anywhere in it
	 * turns the light on again: a <script> element up to its end, an HTML tag, a PHP block,
	 * a javascript: address, and other code up to the end of the statement or line. At most 64 KB.
	 */
	private static function code_block( $text, $offset ) {
		$rest = substr( (string) $text, (int) $offset, 65536 );
		if ( preg_match( '#^<script\b#i', $rest ) ) {
			$end = stripos( $rest, '</script' );
		} elseif ( preg_match( '#^<\?php#i', $rest ) ) {
			$end = strpos( $rest, '?>' );
		} elseif ( '<' === substr( $rest, 0, 1 ) ) {
			$end = strpos( $rest, '>' );
			$end = false === $end ? false : $end + 1;
		} elseif ( preg_match( '/^javascript/i', $rest ) ) {
			$end = strcspn( $rest, "\"'<>\r\n" );
		} else {
			$end = strcspn( $rest, ";\r\n" ) + 1;
		}
		return false === $end ? $rest : substr( $rest, 0, $end );
	}

	/**
	 * SQL code of a trigger, database job or routine, as it is shown in the details, copied and sent by e-mail.
	 * Text in quotes and long hexadecimal values are hidden – a password or a key written into the code would sit there –
	 * and so is everything else that looks like a secret (see redact()). Shortened to 600 characters.
	 * $hidden is set to true when something was hidden.
	 */
	private static function sql_excerpt( $sql, &$hidden = null ) {
		$sql  = (string) $sql;
		$safe = (string) preg_replace_callback(
			'/\'(?:[^\'\\\\]|\\\\.|\'\')*\'|"(?:[^"\\\\]|\\\\.|"")*"/s',
			function ( $m ) {
				return strlen( $m[0] ) > 2 ? $m[0][0] . '***' . $m[0][0] : $m[0]; // An empty '' stays as it is.
			},
			$sql
		);
		$safe   = (string) preg_replace( '/\b0x[0-9a-f]{8,}\b/i', '0x***', $safe );
		$safe   = self::redact( $safe );
		$hidden = $safe !== $sql;
		$safe   = trim( (string) preg_replace( '/\s+/u', ' ', $safe ) );
		return ( function_exists( 'mb_strlen' ) && mb_strlen( $safe ) > 600 ) ? mb_substr( $safe, 0, 600 ) . '…' : $safe;
	}

	private static function sql_note() {
		return __( 'Text in quotes is hidden here (***), because it can contain a password or a key. The full code can be seen in a database tool such as phpMyAdmin.', 'strona-dobra-kontrolki-bezpieczenstwa' );
	}

	/**
	 * Hides what looks like a password, key or token in a fragment that goes to the details, the clipboard or an e-mail:
	 * values after words like "password", "token", "secret", "api_key", and long random-looking strings.
	 */
	private static function redact( $text ) {
		$text = (string) preg_replace( '/((?:pass(?:word|wd)?|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|auth|bearer|license[_-]?key)["\']?\s*(?:=>|[:=])\s*["\']?)[^"\'\s,;&<>)]{4,}/i', '$1***', (string) $text );
		return (string) preg_replace_callback(
			'/[A-Za-z0-9_\-+\/]{40,}={0,2}/',
			function ( $m ) {
				// Only random-looking strings (upper and lower case letters and digits), not long addresses or slugs.
				if ( ! preg_match( '/[A-Z]/', $m[0] ) || ! preg_match( '/[a-z]/', $m[0] ) || ! preg_match( '/\d/', $m[0] ) ) {
					return $m[0];
				}
				return substr( $m[0], 0, 6 ) . '…[' . strlen( $m[0] ) . ']';
			},
			$text
		);
	}

	private static function cut( $text, $start, $length ) {
		$part = function_exists( 'mb_strcut' ) ? mb_strcut( $text, $start, $length, 'UTF-8' ) : substr( $text, $start, $length );
		return wp_check_invalid_utf8( $part, true );
	}

	/** One database check result, in the same shape as the lights from the logs. */
	private static function finding( $check, $cid, $value, $level, $rule, $title, array $extra, $time = 0, $source = 'db', $fp_source = null ) {
		$cid = str_replace( '|', '/', (string) $cid );
		$fp  = md5( null === $fp_source ? (string) $value : (string) $fp_source );
		return array(
			'key'    => 'db|' . $check . '|' . $cid . '|' . $fp,
			'acc'    => $check . '|' . $cid,
			'check'  => $check,
			'fp'     => $fp,
			'value'  => (string) $value,
			'level'  => $level,
			'rule'   => $rule,
			'title'  => $title,
			'time'   => $time ? (float) $time : (float) time(),
			'found'  => ! $time, // No own date – counted from the first detection.
			'ip'     => '',
			'user'   => '',
			'ids'    => array(),
			'row'    => null,
			'extra'  => $extra,
			'source' => $source,
		);
	}

	private static function raw_option( $name ) {
		global $wpdb;
		// Straight from the table, bypassing the option filters (pre_option_*, option_*) – a plugin cannot simply swap the result.
		return $wpdb->get_var( $wpdb->prepare( "SELECT option_value FROM {$wpdb->options} WHERE option_name = %s LIMIT 1", $name ) );
	}

	private static function raw_unserialize( $value ) {
		return is_serialized( $value ) ? @unserialize( $value, array( 'allowed_classes' => false ) ) : $value; // phpcs:ignore
	}

	/** Roles with the manage_options capability (always including administrator), and the full list of roles. */
	private static function admin_roles() {
		global $wpdb;
		$roles = self::raw_unserialize( self::raw_option( $wpdb->prefix . 'user_roles' ) );
		$roles = is_array( $roles ) ? $roles : array();
		$admin = array( 'administrator' );
		foreach ( $roles as $name => $role ) {
			if ( ! empty( $role['capabilities']['manage_options'] ) ) {
				$admin[] = (string) $name;
			}
		}
		return array( array_values( array_unique( $admin ) ), $roles );
	}

	private static function wsal_table_ok() {
		static $ok = null;
		if ( null === $ok ) {
			$ok = false;
			if ( '' !== self::wsal_version() ) {
				$db = self::db();
				$t  = self::tables( $db );
				$ok = $db->get_var( $db->prepare( 'SHOW TABLES LIKE %s', $db->esc_like( $t['occ'] ) ) ) === $t['occ'];
			}
		}
		return $ok;
	}

	/**
	 * Values of one field of WP Activity Log events with these codes, since the given time.
	 * Null when there was no such event at all; otherwise a list of values (it can be empty).
	 */
	private static function wsal_meta_since( array $event_ids, $since, $meta_name ) {
		if ( ! $event_ids || ! self::wsal_table_ok() ) {
			return null;
		}
		$db  = self::db();
		$t   = self::tables( $db );
		$ids = implode( ',', array_map( 'intval', $event_ids ) );
		$occ = $db->get_col( $db->prepare( "SELECT id FROM `{$t['occ']}` WHERE alert_id IN ({$ids}) AND created_on >= %f ORDER BY id DESC LIMIT 200", (float) $since ) );
		if ( ! $occ ) {
			return null;
		}
		$occ_ids = implode( ',', array_map( 'intval', $occ ) );
		return array_map( 'strval', (array) $db->get_col( $db->prepare( "SELECT value FROM `{$t['meta']}` WHERE occurrence_id IN ({$occ_ids}) AND name = %s", $meta_name ) ) );
	}

	/**
	 * Whether WP Activity Log explains a change: 'match' – events of this kind record exactly these values
	 * (every one of $needles is found by $found), 'related' – there were such events, but they do not confirm
	 * these values, 'none' – there was no such event.
	 */
	private static function wsal_explains( array $event_ids, $meta_name, $since, array $needles, callable $found ) {
		$values = self::wsal_meta_since( $event_ids, $since, $meta_name );
		if ( null === $values ) {
			return 'none';
		}
		foreach ( $needles as $needle ) {
			$ok = false;
			foreach ( $values as $value ) {
				if ( $found( (string) $needle, $value ) ) {
					$ok = true;
					break;
				}
			}
			if ( ! $ok ) {
				return 'related';
			}
		}
		return $needles ? 'match' : 'related';
	}

	/**
	 * Compares a value with the stored baseline. The first time it stores the value silently.
	 * If WP Activity Log recorded exactly this change (a light from the logs shows it), it only updates the baseline.
	 * $explain( old, new, since ) returns 'match', 'related' or 'none' (see wsal_explains()).
	 * Returns null or array( 'old' => previous value, 'related' => whether a related but unconfirming event was found ).
	 */
	private static function baseline_changed( array &$state, $acc_key, $value, $explain, $since_log ) {
		$value = (string) $value;
		$fp    = md5( $value );
		$prev  = isset( $state['db_accepted'][ $acc_key ] ) ? $state['db_accepted'][ $acc_key ] : null;
		$fresh = array( 'fp' => $fp, 'value' => $value, 'time' => time() );
		if ( ! $prev ) {
			$state['db_accepted'][ $acc_key ] = $fresh;
			return null;
		}
		if ( $prev['fp'] === $fp ) {
			return null;
		}
		$since   = $since_log ? $since_log : (float) $prev['time'];
		$verdict = is_callable( $explain ) ? $explain( (string) $prev['value'], $value, $since ) : 'none';
		if ( 'match' === $verdict ) {
			$state['db_accepted'][ $acc_key ] = $fresh;
			return null;
		}
		return array( 'old' => (string) $prev['value'], 'related' => 'related' === $verdict );
	}

	/** Inventory from the previous complete check (see db_scan()) and the one being built now. */
	private static $inv_prev = array();
	private static $inv_new  = array();

	/**
	 * When an object (an administrator, an application password, a file) was first seen by the check. Returns
	 * array( first seen, whether it appeared after the plugin started watching – i.e. it is new, whatever its own date says ).
	 */
	private static function first_seen( $kind, $id ) {
		$since = isset( self::$inv_prev['since'] ) ? (int) self::$inv_prev['since'] : 0;
		$prev  = isset( self::$inv_prev[ $kind ][ $id ] ) ? (int) self::$inv_prev[ $kind ][ $id ] : 0;
		// The first check (or the first after the update from 1.7) only records what is there – nothing counts as new.
		$first = $prev ? $prev : ( $since ? time() : (int) self::$inv_new['since'] );
		self::$inv_new[ $kind ][ $id ] = $first;
		return array( $first, $since && $first > $since );
	}

	public static function db_scan( $force = false ) {
		global $wpdb;
		$cached = get_option( self::OPT_DBSCAN );
		if ( ! $force && is_array( $cached ) && isset( $cached['time'], $cached['version'] ) && self::VERSION === $cached['version'] && time() - (int) $cached['time'] < HOUR_IN_SECONDS ) {
			return $cached;
		}
		// One check at a time (the hourly job, the monitor and an administrator can start one at the same moment).
		if ( ! add_option( self::OPT_LOCK, time(), '', false ) ) {
			$locked = (int) get_option( self::OPT_LOCK );
			if ( time() - $locked < 10 * MINUTE_IN_SECONDS ) {
				return is_array( $cached ) ? $cached : null;
			}
			update_option( self::OPT_LOCK, time(), false ); // A check that broke off – take over.
		}

		$state    = self::state();
		$accepted = (array) $state['db_accepted'];
		$settings = self::settings();
		// Look for changes since the previous check (with a margin), so that old log entries explain nothing.
		$since_log = ( is_array( $cached ) && ! empty( $cached['time'] ) ) ? (float) $cached['time'] - 10 * MINUTE_IN_SECONDS : 0;
		$findings  = array();
		$checks    = array();

		// The inventory from the previous check. The first time everything found is "already there" (yellow, to confirm once).
		self::$inv_prev = ( is_array( $cached ) && isset( $cached['inventory']['since'] ) ) ? (array) $cached['inventory'] : array();
		self::$inv_new  = array( 'since' => isset( self::$inv_prev['since'] ) ? (int) self::$inv_prev['since'] : time() );

		global $EZSQL_ERROR;
		self::$app_pass_memo = null;
		$suppress = $wpdb->suppress_errors( true );
		$wordfence = array( 'available' => false );
		$steps     = array(
			'admins'    => function () use ( &$findings, &$checks, &$state, $settings ) {
				self::scan_admins( $findings, $checks, $state, $settings );
			},
			'apppass'   => function () use ( &$findings, &$checks, &$state, $settings ) {
				self::scan_app_passwords( $findings, $checks, $state, $settings );
			},
			'users'     => function () use ( &$findings, &$checks ) {
				self::scan_suspect_users( $findings, $checks );
			},
			'files'     => function () use ( &$findings, &$checks, &$state, $settings ) {
				self::scan_autoload_files( $findings, $checks, $state, $settings );
			},
			'roles'     => function () use ( &$findings, &$checks ) {
				self::scan_roles( $findings, $checks );
			},
			'options'   => function () use ( &$findings, &$checks, &$state, $since_log ) {
				self::scan_key_options( $findings, $checks, $state, $since_log );
			},
			'code'      => function () use ( &$findings, &$checks ) {
				self::scan_code( $findings, $checks );
			},
			'tables'    => function () use ( &$findings, &$checks, &$state, $since_log ) {
				self::scan_tables( $findings, $checks, $state, $since_log );
			},
			'grants'    => function () use ( &$findings, &$checks ) {
				self::scan_grants( $findings, $checks );
			},
			'objects'   => function () use ( &$findings, &$checks ) {
				self::scan_db_objects( $findings, $checks );
			},
			'wordfence' => function () use ( &$findings, &$checks, $settings, &$wordfence ) {
				$wordfence = self::scan_wordfence( $findings, $checks, $settings );
			},
			'cert'      => function () use ( &$findings, &$checks, $settings ) {
				self::scan_cert( $findings, $checks, $settings );
			},
		);
		$all_errors = array();
		foreach ( $steps as $step ) {
			$errors_before = is_array( $EZSQL_ERROR ) ? count( $EZSQL_ERROR ) : 0;
			$checks_before = count( $checks );
			$step();
			// Errors of this step only (WordPress collects them even when they are suppressed).
			$errors = array();
			foreach ( array_slice( is_array( $EZSQL_ERROR ) ? $EZSQL_ERROR : array(), $errors_before ) as $e ) {
				$errors[] = $e['error_str'];
			}
			if ( $errors ) {
				$text       = implode( ' | ', array_unique( $errors ) );
				$all_errors = array_merge( $all_errors, $errors );
				for ( $i = $checks_before; $i < count( $checks ); $i++ ) {
					$checks[ $i ]['error']    = $text;
					$checks[ $i ]['critical'] = (bool) array_intersect( $checks[ $i ]['codes'], self::CRITICAL_CHECKS );
				}
			}
		}
		$wpdb->suppress_errors( $suppress );
		self::$app_pass_memo = null;

		// A failed check keeps its previous results and inventory: a failure must neither hide a light nor look like a removal.
		$failed   = array();
		$complete = array();
		foreach ( $checks as $check ) {
			foreach ( $check['codes'] as $code ) {
				if ( ! empty( $check['error'] ) ) {
					$failed[ $code ] = true;
				} elseif ( empty( $check['partial'] ) ) {
					$complete[ $code ] = true;
				}
			}
		}
		if ( $failed ) {
			$findings = array_values(
				array_filter(
					$findings,
					function ( $f ) use ( $failed ) {
						return empty( $failed[ $f['check'] ] );
					}
				)
			);
			foreach ( ( is_array( $cached ) && isset( $cached['findings'] ) ? (array) $cached['findings'] : array() ) as $old ) {
				if ( ! empty( $failed[ $old['check'] ] ) ) {
					$findings[] = $old;
				}
			}
		}
		// The inventory of a failed check stays as it was; of an incomplete one it keeps also what was not reached this time.
		foreach ( array( 'admin', 'apppass', 'mu' ) as $kind ) {
			$old = isset( self::$inv_prev[ $kind ] ) ? (array) self::$inv_prev[ $kind ] : array();
			$now = isset( self::$inv_new[ $kind ] ) ? (array) self::$inv_new[ $kind ] : array();
			if ( ! empty( $failed[ $kind ] ) ) {
				self::$inv_new[ $kind ] = $old;
			} elseif ( empty( $complete[ $kind ] ) ) {
				self::$inv_new[ $kind ] = $now + $old;
			}
		}

		// Items without their own date keep the first detection time from previous checks.
		$first_seen = array();
		foreach ( ( is_array( $cached ) && isset( $cached['findings'] ) ? (array) $cached['findings'] : array() ) as $old ) {
			$first_seen[ $old['key'] ] = $old['time'];
		}
		foreach ( $findings as &$finding ) {
			if ( ! empty( $finding['found'] ) && isset( $first_seen[ $finding['key'] ] ) ) {
				$finding['time'] = $first_seen[ $finding['key'] ];
			}
		}
		unset( $finding );

		// After the update from 1.7: what was reviewed stays reviewed, although fingerprints are now calculated differently.
		if ( is_array( $cached ) && version_compare( isset( $cached['version'] ) ? (string) $cached['version'] : '0', '1.8.0', '<' ) ) {
			foreach ( $findings as $finding ) {
				if ( ! empty( $finding['legacy_acc'] ) && isset( $state['db_accepted'][ $finding['legacy_acc'] ]['fp'] ) && $state['db_accepted'][ $finding['legacy_acc'] ]['fp'] === $finding['legacy_fp'] ) {
					$state['db_accepted'][ $finding['acc'] ] = array( 'fp' => $finding['fp'], 'value' => $finding['value'], 'time' => time() );
				}
			}
		}
		foreach ( $findings as &$finding ) {
			unset( $finding['legacy_acc'], $finding['legacy_fp'] );
		}
		unset( $finding );

		// What was reviewed but no longer exists is forgotten – only after a complete check of that kind.
		// If it comes back (e.g. the administrator role given to the same account again), the light comes on again.
		$present = array();
		foreach ( $findings as $finding ) {
			$present[ $finding['acc'] ] = true;
		}
		foreach ( array_keys( (array) $state['db_accepted'] ) as $acc ) {
			$code = strtok( (string) $acc, '|' );
			if ( in_array( $code, array( 'opt', 'tables' ), true ) ) {
				continue; // Baselines for comparison, not reviewed items.
			}
			if ( ! empty( $complete[ $code ] ) && empty( $failed[ $code ] ) && empty( $present[ $acc ] ) ) {
				unset( $state['db_accepted'][ $acc ] );
			}
		}

		// Since 1.8.1 the code of triggers, jobs and routines is kept only with text in quotes hidden (the fingerprint
		// stays the same). Accepted values saved by earlier versions may still hold the full code – hide it there too.
		foreach ( (array) $state['db_accepted'] as $acc => $saved ) {
			if ( is_array( $saved ) && isset( $saved['value'] ) && in_array( strtok( (string) $acc, '|' ), array( 'trigger', 'db_event', 'routine' ), true ) ) {
				$state['db_accepted'][ $acc ]['value'] = self::sql_excerpt( $saved['value'] );
			}
		}

		// Save only what the check changed in the state, on a fresh copy (see update_state()).
		$after = (array) $state['db_accepted'];
		self::update_state(
			function ( $fresh ) use ( $accepted, $after ) {
				foreach ( $after as $acc => $value ) {
					if ( ! isset( $accepted[ $acc ] ) || $accepted[ $acc ] !== $value ) {
						$fresh['db_accepted'][ $acc ] = $value;
					}
				}
				foreach ( array_keys( $accepted ) as $acc ) {
					if ( ! array_key_exists( $acc, $after ) ) {
						unset( $fresh['db_accepted'][ $acc ] );
					}
				}
				return $fresh;
			}
		);

		$result = array(
			'version'   => self::VERSION,
			'locale'    => determine_locale(),
			'time'      => time(),
			'findings'  => $findings,
			'checks'    => $checks,
			'wordfence' => $wordfence,
			'error'     => implode( ' | ', array_unique( $all_errors ) ),
			'inventory' => self::$inv_new,
		);
		update_option( self::OPT_DBSCAN, $result, false );
		delete_option( self::OPT_LOCK );
		delete_transient( self::CACHE_KEY );
		return $result;
	}

	private static function scan_admins( array &$findings, array &$checks, array $state, array $settings ) {
		global $wpdb;
		list( $admin_roles, $all_roles ) = self::admin_roles();

		// Accounts with an administrator role or with a risky capability granted directly (without a role).
		$likes = array();
		foreach ( array_merge( $admin_roles, self::RISKY_CAPS ) as $term ) {
			$likes[] = $wpdb->prepare( 'um.meta_value LIKE %s', '%' . $wpdb->esc_like( '"' . $term . '"' ) . '%' );
		}
		$limit = 500;
		$rows  = $wpdb->get_results(
			$wpdb->prepare( "SELECT u.ID, u.user_login, u.user_email, u.user_registered, um.meta_value FROM {$wpdb->users} u INNER JOIN {$wpdb->usermeta} um ON um.user_id = u.ID AND um.meta_key = %s", $wpdb->prefix . 'capabilities' )
			. ' WHERE ' . implode( ' OR ', $likes ) . ' ORDER BY u.ID LIMIT ' . ( $limit + 1 ),
			ARRAY_A
		);
		$rows    = (array) $rows;
		$partial = count( $rows ) > $limit;
		$rows    = array_slice( $rows, 0, $limit );

		// The same list through the regular WordPress API – malicious code can hide an account there.
		$visible = array_map( 'intval', (array) get_users( array( 'role__in' => $admin_roles, 'fields' => 'ID', 'number' => -1 ) ) );
		$window  = max( 1, (int) $settings['window_days'] ) * DAY_IN_SECONDS;
		$count   = 0;

		foreach ( $rows as $r ) {
			$caps = self::raw_unserialize( $r['meta_value'] );
			if ( ! is_array( $caps ) ) {
				continue;
			}
			$roles  = array();
			$direct = array();
			foreach ( $caps as $cap => $on ) {
				if ( ! $on ) {
					continue;
				}
				if ( in_array( (string) $cap, $admin_roles, true ) ) {
					$roles[] = (string) $cap;
				} elseif ( in_array( (string) $cap, self::RISKY_CAPS, true ) && ! isset( $all_roles[ $cap ] ) ) {
					$direct[] = (string) $cap;
				}
			}
			if ( ! $roles && ! $direct ) {
				continue;
			}
			++$count;
			$id         = (int) $r['ID'];
			$registered = max( 0, (int) strtotime( $r['user_registered'] . ' UTC' ) );
			$label      = $r['user_login'] . ' (' . $r['user_email'] . ')';
			// For an administrator the same text as in version 1.7 (so that what was reviewed stays reviewed).
			$value      = $roles
				? $r['user_login'] . ' | ' . $r['user_email'] . ' | ' . implode( ',', $roles ) . ( in_array( 'manage_options', $direct, true ) ? ' | direct manage_options' : '' )
				: $r['user_login'] . ' | ' . $r['user_email'] . ' | direct ' . implode( ',', $direct );
			$extra      = array(
				/* translators: %1$s: user login, %2$d: user ID */ sprintf( __( 'Account: %1$s (ID %2$d)', 'strona-dobra-kontrolki-bezpieczenstwa' ), $r['user_login'], $id ),
				/* translators: %s: e-mail address */ sprintf( __( 'E-mail: %s', 'strona-dobra-kontrolki-bezpieczenstwa' ), $r['user_email'] ),
				/* translators: %s: date and time */ sprintf( __( 'Created: %s', 'strona-dobra-kontrolki-bezpieczenstwa' ), $registered ? self::fmt_time( $registered ) : __( 'no date', 'strona-dobra-kontrolki-bezpieczenstwa' ) ),
				$direct
					? /* translators: %1$s: list of roles, %2$s: list of capabilities */ sprintf( __( 'Capabilities: %1$s + granted directly: %2$s', 'strona-dobra-kontrolki-bezpieczenstwa' ), $roles ? implode( ', ', $roles ) : '-', implode( ', ', $direct ) )
					: /* translators: %s: list of roles */ sprintf( __( 'Capabilities: %s', 'strona-dobra-kontrolki-bezpieczenstwa' ), $roles ? implode( ', ', $roles ) : '-' ),
			);

			// Whether the account got administrator capabilities after the plugin started watching – whatever its creation date.
			$appeared = $roles ? self::first_seen( 'admin', $id )[1] : false;

			if ( $roles && ! in_array( $id, $visible, true ) ) {
				$extra[]    = __( 'The account is in the database, but the user list in the dashboard does not show it. This is how accounts created by malicious code are hidden.', 'strona-dobra-kontrolki-bezpieczenstwa' );
				$findings[] = self::finding( 'hidden_admin', $id, $value, 'red', __( 'Administrator account hidden in the dashboard', 'strona-dobra-kontrolki-bezpieczenstwa' ), /* translators: %s: login and e-mail */ sprintf( __( 'Hidden administrator account: %s', 'strona-dobra-kontrolki-bezpieczenstwa' ), $label ), $extra, $registered );
				continue;
			}
			if ( $direct && ! $roles ) {
				$extra[]    = __( 'Administrative capabilities usually come from a role. Granting them directly to one account is rare and a common trace of a break-in.', 'strona-dobra-kontrolki-bezpieczenstwa' );
				$findings[] = self::finding( 'direct_cap', $id, $value, 'red', __( 'Administrative capabilities granted directly', 'strona-dobra-kontrolki-bezpieczenstwa' ), /* translators: %1$s: login and e-mail, %2$s: list of capabilities */ sprintf( __( 'Account %1$s can: %2$s – without an administrator role', 'strona-dobra-kontrolki-bezpieczenstwa' ), $label, implode( ', ', $direct ) ), $extra, $registered );
				continue;
			}

			$prev = isset( $state['db_accepted'][ 'admin|' . $id ] ) ? $state['db_accepted'][ 'admin|' . $id ] : null;
			if ( $prev && $prev['fp'] !== md5( $value ) ) {
				$extra[]    = /* translators: %s: previous value */ sprintf( __( 'Before: %s', 'strona-dobra-kontrolki-bezpieczenstwa' ), $prev['value'] );
				$extra[]    = __( 'Changing an administrator\'s e-mail is a common step when taking over an account.', 'strona-dobra-kontrolki-bezpieczenstwa' );
				$findings[] = self::finding( 'admin', $id, $value, 'red', __( 'Administrator account details changed', 'strona-dobra-kontrolki-bezpieczenstwa' ), /* translators: %s: login and e-mail */ sprintf( __( 'Changed administrator account: %s', 'strona-dobra-kontrolki-bezpieczenstwa' ), $label ), $extra );
			} elseif ( ! $prev && $registered && time() - $registered < $window ) {
				$extra[]    = __( 'The account was created recently. If it was not you, check it immediately.', 'strona-dobra-kontrolki-bezpieczenstwa' );
				$findings[] = self::finding( 'admin', $id, $value, 'red', __( 'New administrator account', 'strona-dobra-kontrolki-bezpieczenstwa' ), /* translators: %s: login and e-mail */ sprintf( __( 'New administrator account: %s', 'strona-dobra-kontrolki-bezpieczenstwa' ), $label ), $extra, $registered );
			} elseif ( ! $prev && $appeared ) {
				$extra[]    = __( 'The account existed before, but it has had administrator capabilities only since the time shown here. Giving an existing account the administrator role is a common step in a takeover. If it was you, mark it as reviewed.', 'strona-dobra-kontrolki-bezpieczenstwa' );
				$findings[] = self::finding( 'admin', $id, $value, 'red', __( 'Administrator capabilities given to an existing account', 'strona-dobra-kontrolki-bezpieczenstwa' ), /* translators: %s: login and e-mail */ sprintf( __( 'New administrator: %s', 'strona-dobra-kontrolki-bezpieczenstwa' ), $label ), $extra );
			} else {
				$extra[]    = __( 'Confirm once that you know this account. The light will come on again if its e-mail or capabilities change.', 'strona-dobra-kontrolki-bezpieczenstwa' );
				$findings[] = self::finding( 'admin', $id, $value, 'yellow', __( 'Administrator account to confirm', 'strona-dobra-kontrolki-bezpieczenstwa' ), /* translators: %s: login and e-mail */ sprintf( __( 'Administrator account: %s', 'strona-dobra-kontrolki-bezpieczenstwa' ), $label ), $extra );
			}
		}

		$checks[] = array(
			'label'   => __( 'Administrator accounts (straight from the database, compared with the list in the dashboard)', 'strona-dobra-kontrolki-bezpieczenstwa' ),
			'codes'   => array( 'admin', 'hidden_admin', 'direct_cap' ),
			'note'    => /* translators: %d: number of accounts */ sprintf( _n( 'found %d account', 'found %d accounts', $count, 'strona-dobra-kontrolki-bezpieczenstwa' ), $count ) . ( $partial ? /* translators: %d: number of accounts; keep the leading comma and space */ sprintf( __( ', only the first %d were checked', 'strona-dobra-kontrolki-bezpieczenstwa' ), $limit ) : '' ),
			'partial' => $partial,
		);
	}

	/* ---------------------------------------------------------------------
	 * Traces of the December 2026 attack (customers of one Polish hosting company): a file in mu-plugins,
	 * an account like "firstname.lastname27@…" and the application password "WordPress Mobile App".
	 * ------------------------------------------------------------------- */

	/**
	 * All application passwords of all accounts: [ user_id => [ 'login', 'email', 'items' => [...] ] ].
	 * Read once per check (two checks use it). $partial: whether there were more accounts with passwords than the limit.
	 */
	private static $app_pass_memo = null;

	private static function app_passwords( &$partial = null ) {
		global $wpdb;
		if ( null !== self::$app_pass_memo ) {
			$partial = self::$app_pass_memo[1];
			return self::$app_pass_memo[0];
		}
		$limit   = 1000;
		$out     = array();
		$wpdb->last_error = '';
		$rows    = (array) $wpdb->get_results( $wpdb->prepare( "SELECT u.ID, u.user_login, u.user_email, um.meta_value FROM {$wpdb->usermeta} um INNER JOIN {$wpdb->users} u ON u.ID = um.user_id WHERE um.meta_key = %s ORDER BY um.umeta_id LIMIT %d", '_application_passwords', $limit + 1 ), ARRAY_A );
		$partial = count( $rows ) > $limit;
		foreach ( array_slice( $rows, 0, $limit ) as $r ) {
			$list = self::raw_unserialize( $r['meta_value'] );
			if ( ! is_array( $list ) || ! $list ) {
				continue;
			}
			$items = array();
			foreach ( $list as $item ) {
				if ( is_array( $item ) && ! empty( $item['uuid'] ) ) {
					$items[] = array(
						'uuid'      => (string) $item['uuid'],
						'name'      => isset( $item['name'] ) ? (string) $item['name'] : '',
						'created'   => isset( $item['created'] ) ? (int) $item['created'] : 0,
						'last_used' => isset( $item['last_used'] ) ? (int) $item['last_used'] : 0,
						'last_ip'   => isset( $item['last_ip'] ) ? (string) $item['last_ip'] : '',
					);
				}
			}
			if ( $items ) {
				$out[ (int) $r['ID'] ] = array( 'login' => (string) $r['user_login'], 'email' => (string) $r['user_email'], 'items' => $items );
			}
		}
		if ( '' === $wpdb->last_error ) {
			self::$app_pass_memo = array( $out, $partial ); // Only for this check – db_scan() clears it at the start.
		}
		return $out;
	}

	/** An account like "anna.nowak27@random-domain" – the pattern of accounts from the attack on customers of one Polish hosting company. */
	private static function attack_like_name( $text ) {
		return (bool) preg_match( '/^[\p{L}]{2,}\.[\p{L}]{2,}\d{2,3}@[^@\s]+\.[^@\s]+$/u', (string) $text );
	}

	private static function scan_app_passwords( array &$findings, array &$checks, array $state, array $settings ) {
		$partial  = false;
		$all      = self::app_passwords( $partial );
		$window   = max( 1, (int) $settings['window_days'] ) * DAY_IN_SECONDS;
		$count    = 0;
		$on_admin = 0;
		foreach ( $all as $uid => $u ) {
			$user  = get_userdata( $uid );
			$roles = $user ? implode( ', ', (array) $user->roles ) : '';
			foreach ( $u['items'] as $item ) {
				++$count;
				$value   = $item['uuid'] . ' | ' . $item['name'] . ' | ' . $item['created'];
				$acc     = 'apppass|' . $uid . '/' . $item['uuid'];
				// New: created recently by its own date, or found after the plugin started watching (the date can be faked).
				list( , $appeared ) = self::first_seen( 'apppass', $uid . '/' . $item['uuid'] );
				$is_new  = ( $item['created'] && time() - $item['created'] < $window ) || $appeared;
				$suspect = 0 === strcasecmp( trim( $item['name'] ), 'WordPress Mobile App' ) || self::attack_like_name( $u['login'] ) || self::attack_like_name( $u['email'] );
				$known   = isset( $state['db_accepted'][ $acc ] );
				$level   = ( $is_new || $suspect ) && ! $known ? 'red' : 'yellow';
				$extra   = array(
					$roles ? /* translators: %1$s: user login, %2$d: user ID, %3$s: roles */ sprintf( __( 'Account: %1$s (ID %2$d, %3$s)', 'strona-dobra-kontrolki-bezpieczenstwa' ), $u['login'], $uid, $roles ) : /* translators: %1$s: user login, %2$d: user ID */ sprintf( __( 'Account: %1$s (ID %2$d)', 'strona-dobra-kontrolki-bezpieczenstwa' ), $u['login'], $uid ),
					/* translators: %s: e-mail address */ sprintf( __( 'E-mail: %s', 'strona-dobra-kontrolki-bezpieczenstwa' ), $u['email'] ),
					/* translators: %s: application password name */ sprintf( __( 'Password name: “%s”', 'strona-dobra-kontrolki-bezpieczenstwa' ), $item['name'] ),
					/* translators: %s: date and time */ sprintf( __( 'Created: %s', 'strona-dobra-kontrolki-bezpieczenstwa' ), $item['created'] ? self::fmt_time( $item['created'] ) : __( 'no date', 'strona-dobra-kontrolki-bezpieczenstwa' ) ),
					$item['last_used']
						? ( '' !== $item['last_ip'] ? /* translators: %1$s: date and time, %2$s: IP address */ sprintf( __( 'Last used: %1$s from address %2$s', 'strona-dobra-kontrolki-bezpieczenstwa' ), self::fmt_time( $item['last_used'] ), $item['last_ip'] ) : /* translators: %s: date and time */ sprintf( __( 'Last used: %s', 'strona-dobra-kontrolki-bezpieczenstwa' ), self::fmt_time( $item['last_used'] ) ) )
						: /* translators: %s: date and time */ sprintf( __( 'Last used: %s', 'strona-dobra-kontrolki-bezpieczenstwa' ), __( 'never yet', 'strona-dobra-kontrolki-bezpieczenstwa' ) ),
				);
				if ( $suspect ) {
					$extra[] = __( 'Warning: the “WordPress Mobile App” password or an account like “firstname.lastname27@…” was created by a script in the attack on customers of one Polish hosting company (December 2026).', 'strona-dobra-kontrolki-bezpieczenstwa' );
				}
				$extra[] = __( 'The light does not react to the application simply using the password – it comes on again only if this password is deleted and created again, or a new one appears.', 'strona-dobra-kontrolki-bezpieczenstwa' );
				$extra[] = /* translators: %s: user login */ sprintf( __( 'An application password works independently of the regular password – changing that does not turn it off. You remove it in: Users → %s → “Application Passwords” at the bottom → Revoke.', 'strona-dobra-kontrolki-bezpieczenstwa' ), $u['login'] );
				$extra[] = __( 'WP Activity Log records only passwords created manually in the profile; ones created by a script are visible only here.', 'strona-dobra-kontrolki-bezpieczenstwa' );
				$rule    = 'red' === $level ? ( $suspect ? __( 'Application password like in a known attack', 'strona-dobra-kontrolki-bezpieczenstwa' ) : __( 'New application password', 'strona-dobra-kontrolki-bezpieczenstwa' ) ) : __( 'Application password to confirm', 'strona-dobra-kontrolki-bezpieczenstwa' );
				$f       = self::finding( 'apppass', $uid . '/' . $item['uuid'], $value, $level, $rule, /* translators: %1$s: password name, %2$s: user login */ sprintf( __( 'Application password “%1$s” of account %2$s', 'strona-dobra-kontrolki-bezpieczenstwa' ), $item['name'], $u['login'] ), $extra, $item['created'] );
				$f['user'] = $u['login'];
				$f['ip']   = $item['last_ip'];
				$findings[] = $f;

				// A separate light: on while the password is on an administrator account. It goes off by itself once moved.
				if ( $user && user_can( $user, 'manage_options' ) ) {
					++$on_admin;
					$f          = self::finding(
						'apppass_admin',
						$uid . '/' . $item['uuid'],
						'admin | ' . $value,
						'yellow',
						__( 'Application password on an administrator account', 'strona-dobra-kontrolki-bezpieczenstwa' ),
						/* translators: %1$s: password name, %2$s: user login */ sprintf( __( 'Application password “%1$s” on administrator account %2$s', 'strona-dobra-kontrolki-bezpieczenstwa' ), $item['name'], $u['login'] ),
						array(
							/* translators: %1$s: user login, %2$d: user ID, %3$s: roles */ sprintf( __( 'Account: %1$s (ID %2$d, %3$s)', 'strona-dobra-kontrolki-bezpieczenstwa' ), $u['login'], $uid, $roles ),
							/* translators: %s: application password name */ sprintf( __( 'Password name: “%s”', 'strona-dobra-kontrolki-bezpieczenstwa' ), $item['name'] ),
							/* translators: %s: date and time */ sprintf( __( 'Last used: %s', 'strona-dobra-kontrolki-bezpieczenstwa' ), $item['last_used'] ? self::fmt_time( $item['last_used'] ) : __( 'never yet', 'strona-dobra-kontrolki-bezpieczenstwa' ) ),
							__( 'Whoever learns this password (e.g. from the computer with the application) has full control over the site through the REST API – without your main password and without two-factor login.', 'strona-dobra-kontrolki-bezpieczenstwa' ),
							__( 'How to change it: 1) Users → Add New: an account only for the application (e.g. “application”) with the Editor role. 2) In its profile, under “Application Passwords” at the bottom, create a password and enter it in the application together with this account\'s name. 3) Check that the application works (e.g. saves changes). 4) Here, on the administrator account, revoke the old password – this light will go off by itself.', 'strona-dobra-kontrolki-bezpieczenstwa' ),
							__( 'A new password on the application account will turn on the red light “New application password” – that will be you, mark it as reviewed.', 'strona-dobra-kontrolki-bezpieczenstwa' ),
							__( 'If the application does not work with the Editor role (e.g. because it changes site settings), keep the password here and mark this light as reviewed.', 'strona-dobra-kontrolki-bezpieczenstwa' ),
						)
					);
					$f['user']  = $u['login'];
					$findings[] = $f;
				}
			}
		}
		$checks[] = array(
			'label' => __( 'Application passwords (straight from the database – including those created by a script, which are not visible in the logs)', 'strona-dobra-kontrolki-bezpieczenstwa' ),
			'codes'   => array( 'apppass', 'apppass_admin' ),
			'note'    => /* translators: %d: number found */ sprintf( __( 'found %d', 'strona-dobra-kontrolki-bezpieczenstwa' ), $count ) . ( $on_admin ? /* translators: %d: number on administrator accounts */ sprintf( __( ', on administrator accounts: %d', 'strona-dobra-kontrolki-bezpieczenstwa' ), $on_admin ) : '' ) . ( $partial ? /* translators: keep the leading comma and space */ __( ', only the first 1000 accounts with application passwords were checked', 'strona-dobra-kontrolki-bezpieczenstwa' ) : '' ),
			'partial' => $partial,
		);
	}

	private static function scan_suspect_users( array &$findings, array &$checks ) {
		global $wpdb;
		$pass    = self::app_passwords();
		$hits    = 0;
		$batch   = 5000;
		$cap     = 100000;
		$seen    = 0;
		$partial = false;
		$last_id = PHP_INT_MAX;
		do {
			// In batches from the newest account, so that even a large site is checked without running out of memory.
			$rows = (array) $wpdb->get_results( $wpdb->prepare( "SELECT ID, user_login, user_email, user_registered FROM {$wpdb->users} WHERE ID < %d ORDER BY ID DESC LIMIT %d", $last_id, $batch ), ARRAY_A );
			$seen += count( $rows );
			foreach ( $rows as $r ) {
				$last_id  = (int) $r['ID'];
				$by_login = self::attack_like_name( $r['user_login'] );
				if ( ! $by_login && ! self::attack_like_name( $r['user_email'] ) ) {
					continue;
				}
				$id       = (int) $r['ID'];
				$user     = get_userdata( $id );
				$powerful = $user && ( user_can( $user, 'manage_options' ) || user_can( $user, 'edit_others_posts' ) );
				if ( ! $by_login && ! $powerful ) {
					continue; // Addresses like john.smith12@ at a big mail service belong to many real users.
				}
				++$hits;
				$registered = max( 0, (int) strtotime( $r['user_registered'] . ' UTC' ) );
				$level      = $powerful || isset( $pass[ $id ] ) ? 'red' : 'yellow';
				$extra      = array(
					$user ? /* translators: %1$s: user login, %2$d: user ID, %3$s: roles */ sprintf( __( 'Account: %1$s (ID %2$d, %3$s)', 'strona-dobra-kontrolki-bezpieczenstwa' ), $r['user_login'], $id, implode( ', ', (array) $user->roles ) ) : /* translators: %1$s: user login, %2$d: user ID */ sprintf( __( 'Account: %1$s (ID %2$d)', 'strona-dobra-kontrolki-bezpieczenstwa' ), $r['user_login'], $id ),
					/* translators: %s: e-mail address */ sprintf( __( 'E-mail: %s', 'strona-dobra-kontrolki-bezpieczenstwa' ), $r['user_email'] ),
					/* translators: %s: date and time */ sprintf( __( 'Created: %s', 'strona-dobra-kontrolki-bezpieczenstwa' ), $registered ? self::fmt_time( $registered ) : __( 'no date', 'strona-dobra-kontrolki-bezpieczenstwa' ) ),
					/* translators: %d: number of application passwords */ sprintf( __( 'Application passwords: %d', 'strona-dobra-kontrolki-bezpieczenstwa' ), isset( $pass[ $id ] ) ? count( $pass[ $id ]['items'] ) : 0 ),
					__( 'Names like this (firstname.lastname + 2–3 digits + @ + a random domain) were used by accounts created in the attack on customers of one Polish hosting company (December 2026).', 'strona-dobra-kontrolki-bezpieczenstwa' ),
					__( 'If this is a real user (e.g. someone who signed up through a form), mark it as reviewed.', 'strona-dobra-kontrolki-bezpieczenstwa' ),
				);
				$f          = self::finding( 'userpat', $id, $r['user_login'] . ' | ' . $r['user_email'], $level, __( 'Account named like in a known attack', 'strona-dobra-kontrolki-bezpieczenstwa' ), /* translators: %s: user login */ sprintf( __( 'Account %s', 'strona-dobra-kontrolki-bezpieczenstwa' ), $r['user_login'] ), $extra, $registered );
				$f['user']  = $r['user_login'];
				$findings[] = $f;
			}
			if ( $seen >= $cap && count( $rows ) === $batch ) {
				$partial = true;
				break;
			}
		} while ( count( $rows ) === $batch );
		$checks[] = array(
			'label'   => __( 'Accounts named like in a known attack (firstname.lastname27@…)', 'strona-dobra-kontrolki-bezpieczenstwa' ),
			'codes'   => array( 'userpat' ),
			'note'    => /* translators: %d: number of matching accounts */ sprintf( __( 'matching: %d', 'strona-dobra-kontrolki-bezpieczenstwa' ), $hits ) . ( $partial ? /* translators: %d: number of accounts; keep the leading comma and space */ sprintf( __( ', only the newest %d accounts were checked', 'strona-dobra-kontrolki-bezpieczenstwa' ), $cap ) : '' ),
			'partial' => $partial,
		);
	}

	/**
	 * Files WordPress loads by itself: wp-content/mu-plugins and "drop-ins" in wp-content.
	 * mu-plugins are listed the same way WordPress does it (every name ending in .php, also one starting with a dot).
	 */
	private static function autoload_files() {
		$files = array();
		if ( defined( 'WPMU_PLUGIN_DIR' ) && is_dir( WPMU_PLUGIN_DIR ) ) {
			$dir = @opendir( WPMU_PLUGIN_DIR ); // phpcs:ignore
			if ( $dir ) {
				$names = array();
				while ( false !== ( $name = readdir( $dir ) ) ) { // phpcs:ignore WordPress.CodeAnalysis.AssignmentInCondition
					if ( '.php' === substr( $name, -4 ) && is_file( trailingslashit( WPMU_PLUGIN_DIR ) . $name ) ) {
						$names[] = $name;
					}
				}
				closedir( $dir );
				sort( $names );
				foreach ( $names as $name ) {
					$files[] = array( trailingslashit( WPMU_PLUGIN_DIR ) . $name, 'mu-plugins/' . $name, '' );
				}
			}
		}
		$dropins = array(
			'advanced-cache.php'      => __( 'usually a caching plugin (e.g. WP Super Cache)', 'strona-dobra-kontrolki-bezpieczenstwa' ),
			'object-cache.php'        => __( 'usually Redis or another object cache', 'strona-dobra-kontrolki-bezpieczenstwa' ),
			'db.php'                  => __( 'rarely needed – replaces the database connection', 'strona-dobra-kontrolki-bezpieczenstwa' ),
			'db-error.php'            => __( 'custom database error page', 'strona-dobra-kontrolki-bezpieczenstwa' ),
			'install.php'             => __( 'custom installation – rarely needed after the site is installed', 'strona-dobra-kontrolki-bezpieczenstwa' ),
			'maintenance.php'         => __( 'custom maintenance mode page', 'strona-dobra-kontrolki-bezpieczenstwa' ),
			'php-error.php'           => __( 'custom PHP error page', 'strona-dobra-kontrolki-bezpieczenstwa' ),
			'fatal-error-handler.php' => __( 'custom fatal error handling', 'strona-dobra-kontrolki-bezpieczenstwa' ),
			'sunrise.php'             => __( 'only in a network of sites (multisite)', 'strona-dobra-kontrolki-bezpieczenstwa' ),
		);
		// The list WordPress itself uses, if it is loaded – newer versions may add names.
		if ( function_exists( '_get_dropins' ) ) {
			foreach ( array_keys( (array) _get_dropins() ) as $name ) {
				if ( ! isset( $dropins[ $name ] ) ) {
					$dropins[ $name ] = '';
				}
			}
		}
		foreach ( $dropins as $name => $what ) {
			$path = trailingslashit( WP_CONTENT_DIR ) . $name;
			if ( is_file( $path ) ) {
				$files[] = array( $path, $name, $what );
			}
		}
		return $files;
	}

	/** Dangerous code in a PHP file: obfuscation, running submitted data, creating accounts and application passwords. */
	private static function file_danger( $text ) {
		$text      = (string) $text;
		$get_label = __( 'data from the address ($_GET/$_REQUEST)', 'strona-dobra-kontrolki-bezpieczenstwa' );
		$patterns  = array(
			'eval('                         => '/\beval\s*\(/i',
			'assert($…)'                    => '/\bassert\s*\(\s*\$/i',
			'create_function('              => '/\bcreate_function\s*\(/i',
			'gzinflate/str_rot13('          => '/\b(?:gzinflate|gzuncompress|str_rot13)\s*\(/i',
			'base64_decode($…)'             => '/\bbase64_decode\s*\(\s*\$/i',
			__( 'long \\x.. sequence', 'strona-dobra-kontrolki-bezpieczenstwa' ) => '/(?:\\\\x[0-9a-f]{2}){8,}/i',
			__( 'runs server commands', 'strona-dobra-kontrolki-bezpieczenstwa' ) => '/\b(?:shell_exec|passthru|proc_open|popen|system|exec)\s*\(\s*\$/i',
			__( 'creates accounts', 'strona-dobra-kontrolki-bezpieczenstwa' ) => '/\b(?:wp_create_user|wp_insert_user)\s*\(/i',
			__( 'creates application passwords', 'strona-dobra-kontrolki-bezpieczenstwa' ) => '/create_new_application_password/i',
			$get_label                      => '/\$_(?:GET|REQUEST|COOKIE)\s*\[/',
		);
		$found = array();
		foreach ( $patterns as $label => $regex ) {
			if ( preg_match( $regex, $text ) ) {
				$found[] = $label;
			}
		}
		// Merely reading $_GET is harmless – it counts only together with something else from the list.
		if ( array( $get_label ) === $found ) {
			$found = array();
		}
		return $found;
	}

	/**
	 * Known drop-ins of popular plugins – recognized by the file contents. A name counts only when that plugin
	 * is active (read straight from the database): text alone is easy to copy into a malicious file.
	 * Returns array( name of the active plugin or '', name mentioned in the file although that plugin is not active ).
	 */
	private static function dropin_owner( $text ) {
		$known = array(
			'WP Super Cache'     => array( '/WP SUPER CACHE|wp-super-cache|wpsupercache/i', array( 'wp-super-cache/wp-cache.php' ) ),
			'W3 Total Cache'     => array( '/W3 Total Cache|w3tc/i', array( 'w3-total-cache/w3-total-cache.php' ) ),
			'WP Rocket'          => array( '/WP Rocket|wp-rocket/i', array( 'wp-rocket/wp-rocket.php' ) ),
			'LiteSpeed Cache'    => array( '/LiteSpeed/i', array( 'litespeed-cache/litespeed-cache.php' ) ),
			'WP Fastest Cache'   => array( '/WP Fastest Cache|wpFastestCache/i', array( 'wp-fastest-cache/wpFastestCache.php' ) ),
			'Redis Object Cache' => array( '/Redis Object Cache|WP_REDIS/i', array( 'redis-cache/redis-cache.php' ) ),
			'Query Monitor'      => array( '/Query Monitor|QM_DB/i', array( 'query-monitor/query-monitor.php' ) ),
			'Elementor'          => array( '/Elementor Safe Mode/i', array( 'elementor/elementor.php' ) ),
		);
		$active = self::raw_unserialize( self::raw_option( 'active_plugins' ) );
		$active = is_array( $active ) ? array_map( 'strval', $active ) : array();
		$named  = '';
		foreach ( $known as $name => $cfg ) {
			if ( preg_match( $cfg[0], (string) $text ) ) {
				if ( array_intersect( $cfg[1], $active ) ) {
					return array( $name, '' );
				}
				$named = '' === $named ? $name : $named;
			}
		}
		return array( '', $named );
	}

	private static function scan_autoload_files( array &$findings, array &$checks, array $state, array $settings ) {
		$window     = max( 1, (int) $settings['window_days'] ) * DAY_IN_SECONDS;
		$files      = self::autoload_files();
		$unreadable = 0;
		foreach ( $files as $f ) {
			list( $path, $rel, $what ) = $f;
			$size     = (int) @filesize( $path ); // phpcs:ignore
			$mtime    = (int) @filemtime( $path ); // phpcs:ignore
			$readable = is_readable( $path );
			$hash     = $readable ? (string) @md5_file( $path ) : ''; // phpcs:ignore
			if ( '' === $hash ) {
				++$unreadable;
				$hash = 'unreadable|' . $size . '|' . $mtime; // Without the contents a change is noticed by size and date.
			}
			$acc   = 'mu|' . str_replace( '|', '/', $rel );
			$prev  = isset( $state['db_accepted'][ $acc ] ) ? $state['db_accepted'][ $acc ] : null;
			$big   = $size >= 2 * MB_IN_BYTES;
			$body  = $readable && $size > 0 && ! $big ? (string) @file_get_contents( $path ) : ''; // phpcs:ignore
			$risk  = self::file_danger( $body );
			list( $owner, $named ) = self::dropin_owner( $body );
			list( , $appeared )    = self::first_seen( 'mu', $rel );
			$name  = ( $readable && function_exists( 'get_file_data' ) ) ? get_file_data( $path, array( 'name' => 'Plugin Name' ) ) : array( 'name' => '' );
			$extra = array(
				$what ? /* translators: %1$s: file path, %2$s: what the file usually is */ sprintf( __( 'File: wp-content/%1$s (%2$s)', 'strona-dobra-kontrolki-bezpieczenstwa' ), $rel, $what ) : /* translators: %s: file path */ sprintf( __( 'File: wp-content/%s', 'strona-dobra-kontrolki-bezpieczenstwa' ), $rel ),
				/* translators: %s: plugin name from the file header */ sprintf( __( 'Name in the header: %s', 'strona-dobra-kontrolki-bezpieczenstwa' ), '' !== trim( (string) $name['name'] ) ? trim( (string) $name['name'] ) : __( 'none', 'strona-dobra-kontrolki-bezpieczenstwa' ) ),
				/* translators: %1$s: file size, %2$s: date and time */ sprintf( __( 'Size: %1$s, modified: %2$s', 'strona-dobra-kontrolki-bezpieczenstwa' ), size_format( $size ), $mtime ? self::fmt_time( $mtime ) : '?' ),
			);
			if ( 0 === strpos( basename( $rel ), '.' ) ) {
				$extra[] = __( 'The file name starts with a dot, so it is hidden in many file managers – WordPress still runs it. This is rare and suspicious.', 'strona-dobra-kontrolki-bezpieczenstwa' );
			}
			if ( ! $readable ) {
				$extra[] = __( 'The plugin could not read this file, so it could not check its contents. WordPress itself may still be able to run it – ask your hosting company to check it.', 'strona-dobra-kontrolki-bezpieczenstwa' );
			} elseif ( $big ) {
				$extra[] = __( 'The file is over 2 MB, so its contents were not analyzed – only whether it changes. A file this big in this place is unusual.', 'strona-dobra-kontrolki-bezpieczenstwa' );
			}
			if ( $owner ) {
				$extra[] = /* translators: %s: plugin name */ sprintf( __( 'Looks like a file of the %s plugin (that plugin is active).', 'strona-dobra-kontrolki-bezpieczenstwa' ), $owner );
			} elseif ( $named ) {
				$extra[] = /* translators: %s: plugin name */ sprintf( __( 'The file mentions the %s plugin, but that plugin is not active. Either it is a leftover after removing the plugin, or a file pretending to be it.', 'strona-dobra-kontrolki-bezpieczenstwa' ), $named );
			}
			if ( $risk ) {
				$extra[] = /* translators: %s: list of code features found */ sprintf( __( 'The file contains code used by malware: %s. An honest plugin sometimes has it too, but in this place it is rare.', 'strona-dobra-kontrolki-bezpieczenstwa' ), implode( ', ', $risk ) );
			}
			$extra[] = __( 'WordPress runs this file by itself, without activating it and without showing it in the plugin list. In the attack on customers of one Polish hosting company (December 2026) a malicious file briefly appeared in mu-plugins.', 'strona-dobra-kontrolki-bezpieczenstwa' );
			$trusted = $owner && ! $risk;
			if ( $prev && $prev['fp'] !== md5( $hash ) ) {
				$level   = $trusted ? 'yellow' : 'red';
				$rule    = __( 'An auto-loaded file has changed', 'strona-dobra-kontrolki-bezpieczenstwa' );
				$extra[] = $trusted ? /* translators: %s: plugin name */ sprintf( __( 'The file has changed since you confirmed it. %s renews it when its settings change or on an update – if you did that, mark it as reviewed.', 'strona-dobra-kontrolki-bezpieczenstwa' ), $owner ) : __( 'The file has changed since you confirmed it. If you did not update anything, this is serious.', 'strona-dobra-kontrolki-bezpieczenstwa' );
			} elseif ( ! $prev && ( $risk || ( ! $trusted && ( $appeared || ( $mtime && time() - $mtime < $window ) ) ) ) ) {
				$level   = 'red';
				$rule    = __( 'New auto-loaded file', 'strona-dobra-kontrolki-bezpieczenstwa' );
				$extra[] = $appeared && $mtime && time() - $mtime >= $window ? __( 'The file has an old modification date, but it was not there during the earlier checks – the date of a file is easy to fake.', 'strona-dobra-kontrolki-bezpieczenstwa' ) : '';
				$extra[] = __( 'If you do not know where it came from, do not delete it right away – copy the details and pass them to a WordPress specialist or your hosting company.', 'strona-dobra-kontrolki-bezpieczenstwa' );
				$extra   = array_values( array_filter( $extra, 'strlen' ) );
			} else {
				$level   = 'yellow';
				$rule    = __( 'Auto-loaded file to confirm', 'strona-dobra-kontrolki-bezpieczenstwa' );
				$extra[] = __( 'Confirm once that you know this file (hosting or a plugin often adds it). The light will come on again when the file changes.', 'strona-dobra-kontrolki-bezpieczenstwa' );
			}
			$finding = self::finding( 'mu', $rel, $hash, $level, $rule, /* translators: %s: file path */ sprintf( __( 'File wp-content/%s', 'strona-dobra-kontrolki-bezpieczenstwa' ), $rel ), $extra, $appeared ? 0 : $mtime, 'db' );
			$findings[] = $finding;
		}
		$note = /* translators: %d: number of files */ sprintf( __( 'files: %d', 'strona-dobra-kontrolki-bezpieczenstwa' ), count( $files ) );
		if ( $unreadable ) {
			$note .= /* translators: %d: number of files; keep the leading comma and space */ sprintf( __( ', could not be read: %d', 'strona-dobra-kontrolki-bezpieczenstwa' ), $unreadable );
		}
		$checks[] = array( 'label' => __( 'Auto-loaded files (wp-content/mu-plugins and drop-ins)', 'strona-dobra-kontrolki-bezpieczenstwa' ), 'codes' => array( 'mu' ), 'note' => $note );
	}

	private static function scan_roles( array &$findings, array &$checks ) {
		list( $admin_roles, $roles ) = self::admin_roles();
		$risky = self::RISKY_CAPS;

		foreach ( $roles as $name => $role ) {
			if ( 'administrator' === $name || empty( $role['capabilities'] ) || ! is_array( $role['capabilities'] ) ) {
				continue;
			}
			$has = array();
			foreach ( $risky as $cap ) {
				if ( ! empty( $role['capabilities'][ $cap ] ) ) {
					$has[] = $cap;
				}
			}
			if ( ! $has ) {
				continue;
			}
			$display    = isset( $role['name'] ) ? (string) $role['name'] : (string) $name;
			$level      = ( in_array( 'manage_options', $has, true ) || in_array( 'promote_users', $has, true ) ) ? 'red' : 'yellow';
			$findings[] = self::finding(
				'role',
				$name,
				implode( ', ', $has ),
				$level,
				__( 'Role with administrative capabilities', 'strona-dobra-kontrolki-bezpieczenstwa' ),
				/* translators: %1$s: role display name, %2$s: role slug, %3$s: list of capabilities */ sprintf( __( 'Role “%1$s” (%2$s) can: %3$s', 'strona-dobra-kontrolki-bezpieczenstwa' ), $display, $name, implode( ', ', $has ) ),
				array( __( 'Plugins (e.g. a shop) sometimes grant such capabilities, but added to a regular role they can be a trace of a break-in. If you know them, mark them as reviewed.', 'strona-dobra-kontrolki-bezpieczenstwa' ) )
			);
		}

		$default_role = (string) self::raw_option( 'default_role' );
		if ( in_array( $default_role, $admin_roles, true ) ) {
			$findings[] = self::finding( 'defrole_admin', 'default_role', $default_role, 'red', __( 'New users get administrator capabilities', 'strona-dobra-kontrolki-bezpieczenstwa' ), /* translators: %s: role slug */ sprintf( __( 'Default role of new users: %s', 'strona-dobra-kontrolki-bezpieczenstwa' ), $default_role ), array( __( 'Every new account (e.g. from registration) will get full capabilities. This is a classic way of taking over a site. Change it in Settings → General.', 'strona-dobra-kontrolki-bezpieczenstwa' ) ) );
		}
		if ( '1' === (string) self::raw_option( 'users_can_register' ) ) {
			$findings[] = self::finding( 'register_on', 'users_can_register', '1', 'yellow', __( 'New user registration is on', 'strona-dobra-kontrolki-bezpieczenstwa' ), /* translators: %s: role slug */ sprintf( __( 'Anyone can create an account (default role: %s)', 'strona-dobra-kontrolki-bezpieczenstwa' ), $default_role ), array( __( 'If registration is intentional (e.g. for course participants), mark it as reviewed. The light will come on again if someone turns it off and on.', 'strona-dobra-kontrolki-bezpieczenstwa' ) ) );
		}

		$checks[] = array(
			'label' => __( 'Roles, default role and registration', 'strona-dobra-kontrolki-bezpieczenstwa' ),
			'codes' => array( 'role', 'defrole_admin', 'register_on' ),
			'note'  => /* translators: %1$d: number of roles, %2$s: default role, %3$s: on or off */ sprintf( __( 'roles: %1$d, default: %2$s, registration: %3$s', 'strona-dobra-kontrolki-bezpieczenstwa' ), count( $roles ), '' !== $default_role ? $default_role : '?', '1' === (string) self::raw_option( 'users_can_register' ) ? _x( 'on', 'registration', 'strona-dobra-kontrolki-bezpieczenstwa' ) : _x( 'off', 'registration', 'strona-dobra-kontrolki-bezpieczenstwa' ) ),
		);
	}

	private static function scan_key_options( array &$findings, array &$checks, array &$state, $since_log ) {
		$watch = array(
			'siteurl'            => array( __( 'WordPress address (siteurl)', 'strona-dobra-kontrolki-bezpieczenstwa' ), 'red', array( 6024 ) ),
			'home'               => array( __( 'Site address (home)', 'strona-dobra-kontrolki-bezpieczenstwa' ), 'red', array( 6025 ) ),
			'admin_email'        => array( __( 'Site administrator e-mail', 'strona-dobra-kontrolki-bezpieczenstwa' ), 'red', array( 6003, 6073 ) ),
			'default_role'       => array( __( 'Default role of new users', 'strona-dobra-kontrolki-bezpieczenstwa' ), 'red', array( 6002 ) ),
			'users_can_register' => array( __( 'User registration', 'strona-dobra-kontrolki-bezpieczenstwa' ), 'red', array( 6001 ) ),
			'template'           => array( __( 'Theme (template)', 'strona-dobra-kontrolki-bezpieczenstwa' ), 'yellow', array( 5006 ) ),
			'stylesheet'         => array( __( 'Theme (stylesheet)', 'strona-dobra-kontrolki-bezpieczenstwa' ), 'yellow', array( 5006 ) ),
			'active_plugins'     => array( __( 'List of active plugins', 'strona-dobra-kontrolki-bezpieczenstwa' ), 'yellow', array( 5001, 5002, 5003 ) ),
		);
		// Which field of the WP Activity Log event holds the new value, and how to compare it.
		$same_url = function ( $needle, $value ) {
			return untrailingslashit( strtolower( trim( $needle ) ) ) === untrailingslashit( strtolower( trim( $value ) ) );
		};
		$same     = function ( $needle, $value ) {
			return strtolower( trim( $needle ) ) === strtolower( trim( $value ) );
		};
		$in_path  = function ( $needle, $value ) {
			return '' !== $needle && false !== stripos( str_replace( '\\', '/', $value ), '/' . $needle );
		};
		$fields   = array(
			'siteurl'            => array( 'new_url', $same_url ),
			'home'               => array( 'new_url', $same_url ),
			'admin_email'        => array( 'NewEmail', $same ),
			'default_role'       => array( 'NewRole', $same ),
			'users_can_register' => array( 'EventType', $same ),
			'template'           => array( 'Theme', $in_path ),
			'stylesheet'         => array( 'Theme', $in_path ),
			'active_plugins'     => array( 'PluginFile', $in_path ),
		);

		foreach ( $watch as $name => $cfg ) {
			$value = (string) self::raw_option( $name );
			if ( 'active_plugins' === $name ) {
				$list = self::raw_unserialize( $value );
				$list = is_array( $list ) ? array_map( 'strval', array_values( $list ) ) : array();
				sort( $list );
				$value = implode( "\n", $list );
			}
			$field   = $fields[ $name ];
			$explain = function ( $old, $new, $since ) use ( $name, $cfg, $field ) {
				if ( 'active_plugins' === $name ) {
					$a       = array_filter( explode( "\n", $old ) );
					$b       = array_filter( explode( "\n", $new ) );
					$needles = array_merge( array_diff( $b, $a ), array_diff( $a, $b ) );
				} elseif ( 'users_can_register' === $name ) {
					$needles = array( '1' === trim( $new ) ? 'enabled' : 'disabled' );
				} else {
					$needles = array( $new );
				}
				return self::wsal_explains( $cfg[2], $field[0], $since, $needles, $field[1] );
			};
			$changed = self::baseline_changed( $state, 'opt|' . $name, $value, $explain, $since_log );
			if ( ! $changed ) {
				continue;
			}
			$extra = array();
			if ( 'active_plugins' === $name ) {
				$old     = array_filter( explode( "\n", $changed['old'] ) );
				$new     = array_filter( explode( "\n", $value ) );
				$added   = array_diff( $new, $old );
				$removed = array_diff( $old, $new );
				if ( $added ) {
					$extra[] = /* translators: %s: list of plugins */ sprintf( __( 'Activated: %s', 'strona-dobra-kontrolki-bezpieczenstwa' ), implode( ', ', $added ) );
				}
				if ( $removed ) {
					$extra[] = /* translators: %s: list of plugins */ sprintf( __( 'Deactivated: %s', 'strona-dobra-kontrolki-bezpieczenstwa' ), implode( ', ', $removed ) );
				}
			} else {
				$extra[] = /* translators: %s: previous value */ sprintf( __( 'Was: %s', 'strona-dobra-kontrolki-bezpieczenstwa' ), '' === $changed['old'] ? __( '(empty)', 'strona-dobra-kontrolki-bezpieczenstwa' ) : $changed['old'] );
				$extra[] = /* translators: %s: current value */ sprintf( __( 'Is: %s', 'strona-dobra-kontrolki-bezpieczenstwa' ), '' === $value ? __( '(empty)', 'strona-dobra-kontrolki-bezpieczenstwa' ) : $value );
			}
			$extra[]    = $changed['related']
				? __( 'WP Activity Log recorded a change of this setting, but not to this value. Perhaps it was changed again in another way – check it.', 'strona-dobra-kontrolki-bezpieczenstwa' )
				: __( 'WP Activity Log did not record this change. It may have been made directly in the database: through SQL injection or a tool that bypasses WordPress (phpMyAdmin, a site migration, hosting).', 'strona-dobra-kontrolki-bezpieczenstwa' );
			$findings[] = self::finding( 'opt', $name, $value, $cfg[1], __( 'Important setting changed without a trace in the logs', 'strona-dobra-kontrolki-bezpieczenstwa' ), /* translators: %s: name of the setting */ sprintf( __( '%s – changed in the database', 'strona-dobra-kontrolki-bezpieczenstwa' ), $cfg[0] ), $extra );
		}

		$checks[] = array(
			'label' => __( 'Important settings: site address, administrator e-mail, default role, registration, theme, active plugins', 'strona-dobra-kontrolki-bezpieczenstwa' ),
			'codes' => array( 'opt' ),
			'note'  => __( 'compared with the stored baseline; a change that WP Activity Log recorded with exactly this value does not light up here', 'strona-dobra-kontrolki-bezpieczenstwa' ),
		);
	}

	// The LIKE conditions below are only fixed column names and %s (like_placeholders); the values go through $wpdb->prepare().
	// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare, WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber, PluginCheck.Security.DirectDB.UnescapedDBParameter
	private static function scan_code( array &$findings, array &$checks ) {
		global $wpdb;
		$terms = self::code_like_terms();
		$like  = self::like_placeholders( 'post_content', $terms ); // Only fixed column names and %s.

		// First only the IDs of everything that may contain code (newest first), then the contents in small portions –
		// so that many allowed embeds do not push older findings out of the check and do not use up the memory.
		$partial = array();

		// Posts, pages, blocks, templates (without revisions, trash and the embed cache).
		$rows = self::rows_by_ids(
			$wpdb->prepare(
				"SELECT ID FROM {$wpdb->posts} WHERE post_type NOT IN ('revision','oembed_cache') AND post_status NOT IN ('auto-draft','trash') AND {$like} ORDER BY post_modified_gmt DESC, ID DESC", // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- $like is only "column LIKE %s".
				self::like_values( $terms )
			),
			"SELECT ID, post_title, post_type, post_status, post_modified_gmt, post_author, post_content FROM {$wpdb->posts} WHERE ID IN (%s)",
			'%d',
			5000,
			$partial['post']
		);
		$posts = 0;
		foreach ( $rows as $r ) {
			$m = self::code_matches( $r['post_content'] );
			if ( ! $m ) {
				continue;
			}
			++$posts;
			$author     = get_userdata( (int) $r['post_author'] );
			$modified   = max( 0, (int) strtotime( $r['post_modified_gmt'] . ' UTC' ) );
			$extra      = array(
				/* translators: %s: list of code features found */ sprintf( __( 'Found: %s', 'strona-dobra-kontrolki-bezpieczenstwa' ), implode( ', ', $m['labels'] ) ),
				$author ? /* translators: %1$s: date and time, %2$s: user login */ sprintf( __( 'Last change: %1$s, author: %2$s', 'strona-dobra-kontrolki-bezpieczenstwa' ), $modified ? self::fmt_time( $modified ) : __( 'no date', 'strona-dobra-kontrolki-bezpieczenstwa' ), $author->user_login ) : /* translators: %s: date and time */ sprintf( __( 'Last change: %s', 'strona-dobra-kontrolki-bezpieczenstwa' ), $modified ? self::fmt_time( $modified ) : __( 'no date', 'strona-dobra-kontrolki-bezpieczenstwa' ) ),
				/* translators: %s: URL */ sprintf( __( 'Edit: %s', 'strona-dobra-kontrolki-bezpieczenstwa' ), admin_url( 'post.php?post=' . (int) $r['ID'] . '&action=edit' ) ),
				__( 'Fragments:', 'strona-dobra-kontrolki-bezpieczenstwa' ),
			);
			foreach ( $m['snippets'] as $snip ) {
				$extra[] = '  ' . $snip;
			}
			$title      = '' !== trim( (string) $r['post_title'] ) ? $r['post_title'] : __( '(no title)', 'strona-dobra-kontrolki-bezpieczenstwa' );
			$findings[] = self::finding(
				'post',
				(int) $r['ID'],
				implode( ', ', $m['labels'] ),
				$m['level'],
				'red' === $m['level'] ? __( 'Obfuscated code in content (typical for malware)', 'strona-dobra-kontrolki-bezpieczenstwa' ) : __( 'Script or embed in content', 'strona-dobra-kontrolki-bezpieczenstwa' ),
				/* translators: %1$s: post title, %2$s: post type, %3$s: post status, %4$d: post ID */ sprintf( __( 'Code in content: “%1$s” (%2$s, %3$s, ID %4$d)', 'strona-dobra-kontrolki-bezpieczenstwa' ), $title, $r['post_type'], $r['post_status'], (int) $r['ID'] ),
				$extra,
				$modified,
				'db',
				$m['print']
			);
			$findings[] = self::with_legacy( array_pop( $findings ), $m );
		}

		// Approved comments – a script that made it to publication is an attempt to attack visitors.
		$like_c = self::like_placeholders( 'comment_content', $terms );
		$rows   = self::rows_by_ids(
			$wpdb->prepare(
				"SELECT comment_ID FROM {$wpdb->comments} WHERE comment_approved = '1' AND {$like_c} ORDER BY comment_date_gmt DESC, comment_ID DESC", // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- $like_c is only "column LIKE %s".
				self::like_values( $terms )
			),
			"SELECT comment_ID, comment_post_ID, comment_author, comment_author_IP, comment_date_gmt, comment_content FROM {$wpdb->comments} WHERE comment_ID IN (%s)",
			'%d',
			2000,
			$partial['comment']
		);
		$comments = 0;
		foreach ( $rows as $r ) {
			$m = self::code_matches( $r['comment_content'] );
			if ( ! $m ) {
				continue;
			}
			++$comments;
			$date  = max( 0, (int) strtotime( $r['comment_date_gmt'] . ' UTC' ) );
			$extra = array(
				/* translators: %s: list of code features found */ sprintf( __( 'Found: %s', 'strona-dobra-kontrolki-bezpieczenstwa' ), implode( ', ', $m['labels'] ) ),
				/* translators: %1$s: comment author, %2$s: IP address, %3$s: date and time */ sprintf( __( 'Author: %1$s, IP: %2$s, date: %3$s', 'strona-dobra-kontrolki-bezpieczenstwa' ), $r['comment_author'], $r['comment_author_IP'], $date ? self::fmt_time( $date ) : $r['comment_date_gmt'] ),
				/* translators: %s: URL */ sprintf( __( 'Edit: %s', 'strona-dobra-kontrolki-bezpieczenstwa' ), admin_url( 'comment.php?action=editcomment&c=' . (int) $r['comment_ID'] ) ),
				__( 'Fragments:', 'strona-dobra-kontrolki-bezpieczenstwa' ),
			);
			foreach ( $m['snippets'] as $snip ) {
				$extra[] = '  ' . $snip;
			}
			$findings[] = self::with_legacy( self::finding( 'comment', (int) $r['comment_ID'], implode( ', ', $m['labels'] ), 'red', __( 'Code in an approved comment', 'strona-dobra-kontrolki-bezpieczenstwa' ), /* translators: %1$d: comment ID, %2$s: comment author */ sprintf( __( 'Comment #%1$d by “%2$s” contains code', 'strona-dobra-kontrolki-bezpieczenstwa' ), (int) $r['comment_ID'], $r['comment_author'] ), $extra, $date, 'db', $m['print'] ), $m );
		}

		// Options (without transients and this plugin's own data).
		$like_o = self::like_placeholders( 'option_value', $terms );
		$rows   = self::rows_by_ids(
			$wpdb->prepare(
				"SELECT option_id FROM {$wpdb->options} WHERE option_name NOT LIKE %s AND option_name NOT LIKE %s AND option_name NOT LIKE %s AND option_name NOT LIKE %s AND {$like_o} ORDER BY option_id DESC", // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- $like_o is only "column LIKE %s".
				array_merge(
					array(
						$wpdb->esc_like( '_transient_' ) . '%',
						$wpdb->esc_like( '_site_transient_' ) . '%',
						$wpdb->esc_like( 'kontrolki_' ) . '%',
						$wpdb->esc_like( 'wsal_lampki_' ) . '%',
					),
					self::like_values( $terms )
				)
			),
			"SELECT option_id, option_name, option_value FROM {$wpdb->options} WHERE option_id IN (%s)",
			'%d',
			2000,
			$partial['option']
		);
		$options = 0;
		foreach ( $rows as $r ) {
			$m = self::code_matches( $r['option_value'] );
			if ( ! $m ) {
				continue;
			}
			++$options;
			$extra = array( /* translators: %s: list of code features found */ sprintf( __( 'Found: %s', 'strona-dobra-kontrolki-bezpieczenstwa' ), implode( ', ', $m['labels'] ) ), __( 'Fragments:', 'strona-dobra-kontrolki-bezpieczenstwa' ) );
			foreach ( $m['snippets'] as $snip ) {
				$extra[] = '  ' . $snip;
			}
			$extra[]    = __( 'Code in options is saved by, among others, script-inserting plugins (e.g. Google Analytics) and HTML widgets. If it is your code, mark it as reviewed.', 'strona-dobra-kontrolki-bezpieczenstwa' );
			$findings[] = self::with_legacy( self::finding( 'option', $r['option_name'], implode( ', ', $m['labels'] ), $m['level'], 'red' === $m['level'] ? __( 'Obfuscated code in settings (options)', 'strona-dobra-kontrolki-bezpieczenstwa' ) : __( 'Script in settings (options)', 'strona-dobra-kontrolki-bezpieczenstwa' ), /* translators: %s: option name */ sprintf( __( 'Code in option “%s”', 'strona-dobra-kontrolki-bezpieczenstwa' ), $r['option_name'] ), $extra, 0, 'db', $m['print'] ), $m );
		}

		$more     = /* translators: keep the leading comma and space */ __( ', only the newest were checked (very many records)', 'strona-dobra-kontrolki-bezpieczenstwa' );
		$checks[] = array( 'label' => __( 'Code in posts, pages and blocks', 'strona-dobra-kontrolki-bezpieczenstwa' ), 'codes' => array( 'post' ), 'note' => /* translators: %d: number of items */ sprintf( __( 'with code: %d', 'strona-dobra-kontrolki-bezpieczenstwa' ), $posts ) . ( $partial['post'] ? $more : '' ), 'partial' => $partial['post'] );
		$checks[] = array( 'label' => __( 'Code in approved comments', 'strona-dobra-kontrolki-bezpieczenstwa' ), 'codes' => array( 'comment' ), 'note' => /* translators: %d: number of items */ sprintf( __( 'with code: %d', 'strona-dobra-kontrolki-bezpieczenstwa' ), $comments ) . ( $partial['comment'] ? $more : '' ), 'partial' => $partial['comment'] );
		$checks[] = array( 'label' => __( 'Code in settings (options)', 'strona-dobra-kontrolki-bezpieczenstwa' ), 'codes' => array( 'option' ), 'note' => /* translators: %d: number of items */ sprintf( __( 'with code: %d', 'strona-dobra-kontrolki-bezpieczenstwa' ), $options ) . ( $partial['option'] ? $more : '' ), 'partial' => $partial['option'] );
	}

	/**
	 * Rows read in portions of 50 (a generator – only one portion is in memory at a time): $ids_sql gives the IDs
	 * in the order to check (at most $cap, $partial says whether there were more), $rows_sql reads the full rows
	 * with the ID as the first column – (%s) in it is replaced by the list of placeholders.
	 */
	private static function rows_by_ids( $ids_sql, $rows_sql, $placeholder, $cap, &$partial ) {
		global $wpdb;
		$ids     = array_map( 'intval', (array) $wpdb->get_col( $ids_sql . ' LIMIT ' . ( (int) $cap + 1 ) ) ); // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared -- $ids_sql was prepared by the caller; the limit is a number.
		$partial = count( $ids ) > $cap;
		$ids     = array_slice( $ids, 0, $cap );
		foreach ( array_chunk( $ids, 50 ) as $chunk ) {
			$sql  = str_replace( '(%s)', '(' . implode( ',', array_fill( 0, count( $chunk ), $placeholder ) ) . ')', $rows_sql );
			$rows = (array) $wpdb->get_results( $wpdb->prepare( $sql, $chunk ), ARRAY_A ); // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared -- a fixed query of the caller with one %d per ID.
			// Keep the order of the IDs (newest first).
			$by_id = array();
			foreach ( $rows as $row ) {
				$by_id[ (int) reset( $row ) ] = $row;
			}
			foreach ( $chunk as $id ) {
				if ( isset( $by_id[ $id ] ) ) {
					yield $by_id[ $id ];
				}
			}
		}
	}

	/** Adds the fingerprint of version 1.7 to a code finding, to carry over what was already reviewed (see db_scan()). */
	private static function with_legacy( array $finding, array $m ) {
		$finding['legacy_acc'] = $finding['acc'];
		$finding['legacy_fp']  = md5( $m['legacy'] );
		return $finding;
	}

	// phpcs:enable WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare, WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber, PluginCheck.Security.DirectDB.UnescapedDBParameter

	private static function scan_tables( array &$findings, array &$checks, array &$state, $since_log ) {
		global $wpdb;
		$tables = array_map( 'strval', (array) $wpdb->get_col( 'SHOW TABLES' ) );
		sort( $tables );
		$value   = implode( "\n", $tables );
		// Explained only when WP Activity Log recorded every added and removed table by name (one event per table).
		$explain = function ( $old, $new, $since ) {
			$a = array_filter( explode( "\n", $old ) );
			$b = array_filter( explode( "\n", $new ) );
			return self::wsal_explains(
				self::TABLE_EVENT_IDS,
				'TableNames',
				$since,
				array_merge( array_diff( $b, $a ), array_diff( $a, $b ) ),
				function ( $needle, $value ) {
					return $needle === trim( $value );
				}
			);
		};
		$changed = self::baseline_changed( $state, 'tables|all', $value, $explain, $since_log );
		if ( $changed ) {
			$old     = array_filter( explode( "\n", $changed['old'] ) );
			$added   = array_diff( $tables, $old );
			$removed = array_diff( $old, $tables );
			$extra   = array();
			if ( $added ) {
				$extra[] = /* translators: %s: list of tables */ sprintf( __( 'New: %s', 'strona-dobra-kontrolki-bezpieczenstwa' ), implode( ', ', $added ) );
			}
			if ( $removed ) {
				$extra[] = /* translators: %s: list of tables */ sprintf( __( 'Removed: %s', 'strona-dobra-kontrolki-bezpieczenstwa' ), implode( ', ', $removed ) );
			}
			if ( $changed['related'] ) {
				$extra[] = __( 'WP Activity Log recorded changes of tables, but not of all of these.', 'strona-dobra-kontrolki-bezpieczenstwa' );
			}
			$extra[]    = __( 'Tables are usually created by a new plugin. If you did not install anything and WP Activity Log did not record it, it is worth checking where they came from.', 'strona-dobra-kontrolki-bezpieczenstwa' );
			$findings[] = self::finding( 'tables', 'all', $value, 'yellow', __( 'List of database tables changed without a trace in the logs', 'strona-dobra-kontrolki-bezpieczenstwa' ), /* translators: %1$d: tables added, %2$d: tables removed */ sprintf( __( 'Tables in the database: +%1$d / -%2$d', 'strona-dobra-kontrolki-bezpieczenstwa' ), count( $added ), count( $removed ) ), $extra );
		}
		$checks[] = array( 'label' => __( 'List of database tables', 'strona-dobra-kontrolki-bezpieczenstwa' ), 'codes' => array( 'tables' ), 'note' => /* translators: %d: number of tables */ sprintf( __( 'tables: %d', 'strona-dobra-kontrolki-bezpieczenstwa' ), count( $tables ) ) );
	}

	private static function scan_grants( array &$findings, array &$checks ) {
		global $wpdb;
		$grants = $wpdb->get_col( 'SHOW GRANTS' );
		if ( ! $grants ) {
			$checks[] = array( 'label' => __( 'Database account privileges', 'strona-dobra-kontrolki-bezpieczenstwa' ), 'codes' => array( 'grants' ), 'note' => __( 'the server did not allow reading them (normal on some hosting)', 'strona-dobra-kontrolki-bezpieczenstwa' ) );
			return;
		}
		$wide = array();
		foreach ( (array) $grants as $grant ) {
			// A password (even hashed) must not end up in an e-mail or the clipboard.
			$grant = preg_replace( "/(IDENTIFIED (?:BY PASSWORD|VIA \S+ USING|WITH \S+ AS|BY))\s+'[^']*'/i", "$1 '***'", (string) $grant );
			if ( preg_match( '/^GRANT\s+(.+?)\s+ON\s+\*\.\*\s+TO/i', $grant, $m ) && 'USAGE' !== strtoupper( trim( $m[1] ) ) ) {
				$wide[] = $grant;
			} elseif ( false !== stripos( $grant, 'WITH GRANT OPTION' ) ) {
				$wide[] = $grant;
			}
		}
		if ( $wide ) {
			$extra      = array_merge( $wide, array( __( 'It is safer when the WordPress account has privileges only to its own database – with SQL injection this limits the damage. Hosting or the server administrator can change it.', 'strona-dobra-kontrolki-bezpieczenstwa' ) ) );
			$findings[] = self::finding( 'grants', 'db_user', implode( "\n", $wide ), 'yellow', __( 'The database account has wide privileges', 'strona-dobra-kontrolki-bezpieczenstwa' ), __( 'The site\'s database account has privileges to the whole database server (*.*)', 'strona-dobra-kontrolki-bezpieczenstwa' ), $extra );
		}
		$checks[] = array( 'label' => __( 'Database account privileges', 'strona-dobra-kontrolki-bezpieczenstwa' ), 'codes' => array( 'grants' ), 'note' => $wide ? __( 'wide', 'strona-dobra-kontrolki-bezpieczenstwa' ) : __( 'only to its own database', 'strona-dobra-kontrolki-bezpieczenstwa' ) );
	}

	/**
	 * Triggers, scheduled events (EVENT) and routines in the site's database.
	 * WordPress and typical plugins do not use them, and malicious code can, for example, add an administrator account
	 * on every new comment or post.
	 */
	private static function scan_db_objects( array &$findings, array &$checks ) {
		global $wpdb;
		$triggers = $wpdb->get_results( 'SELECT TRIGGER_NAME, EVENT_MANIPULATION, EVENT_OBJECT_TABLE, ACTION_TIMING, ACTION_STATEMENT, DEFINER, CREATED FROM information_schema.TRIGGERS WHERE TRIGGER_SCHEMA = DATABASE()', ARRAY_A );
		foreach ( (array) $triggers as $r ) {
			$head  = $r['EVENT_OBJECT_TABLE'] . ' ' . $r['ACTION_TIMING'] . ' ' . $r['EVENT_MANIPULATION'] . ' ';
			$code  = self::sql_excerpt( $r['ACTION_STATEMENT'], $hidden );
			$extra = array(
				/* translators: %s: SQL statement */ sprintf( __( 'What it does: %s', 'strona-dobra-kontrolki-bezpieczenstwa' ), $code ),
				$r['CREATED'] ? /* translators: %1$s: database user, %2$s: date */ sprintf( _x( 'Created by: %1$s, date: %2$s', 'trigger', 'strona-dobra-kontrolki-bezpieczenstwa' ), $r['DEFINER'], $r['CREATED'] ) : /* translators: %s: database user */ sprintf( _x( 'Created by: %s', 'trigger', 'strona-dobra-kontrolki-bezpieczenstwa' ), $r['DEFINER'] ),
				__( 'WordPress and typical plugins do not use triggers. If you do not know where it came from, back up the database and remove it (DROP TRIGGER) – preferably together with your hosting company.', 'strona-dobra-kontrolki-bezpieczenstwa' ),
			);
			if ( $hidden ) {
				array_splice( $extra, 1, 0, array( self::sql_note() ) );
			}
			$findings[] = self::finding(
				'trigger',
				$r['TRIGGER_NAME'],
				$head . $code,
				'red',
				__( 'Trigger in the database', 'strona-dobra-kontrolki-bezpieczenstwa' ),
				/* translators: %1$s: trigger name, %2$s: table, %3$s: BEFORE/AFTER, %4$s: INSERT/UPDATE/DELETE */ sprintf( __( 'Trigger “%1$s” on table %2$s (%3$s %4$s)', 'strona-dobra-kontrolki-bezpieczenstwa' ), $r['TRIGGER_NAME'], $r['EVENT_OBJECT_TABLE'], $r['ACTION_TIMING'], $r['EVENT_MANIPULATION'] ),
				$extra,
				0,
				'db',
				$head . $r['ACTION_STATEMENT'] // The fingerprint comes from the full code, so any change turns the light on again.
			);
		}

		$events = $wpdb->get_results( 'SELECT EVENT_NAME, EVENT_DEFINITION, INTERVAL_VALUE, INTERVAL_FIELD, STATUS, DEFINER, CREATED FROM information_schema.EVENTS WHERE EVENT_SCHEMA = DATABASE()', ARRAY_A );
		foreach ( (array) $events as $r ) {
			$code  = self::sql_excerpt( $r['EVENT_DEFINITION'], $hidden );
			$extra = array(
				/* translators: %s: SQL statement */ sprintf( __( 'What it does: %s', 'strona-dobra-kontrolki-bezpieczenstwa' ), $code ),
				$r['CREATED'] ? /* translators: %1$s: database user, %2$s: date */ sprintf( _x( 'Created by: %1$s, date: %2$s', 'database job', 'strona-dobra-kontrolki-bezpieczenstwa' ), $r['DEFINER'], $r['CREATED'] ) : /* translators: %s: database user */ sprintf( _x( 'Created by: %s', 'database job', 'strona-dobra-kontrolki-bezpieczenstwa' ), $r['DEFINER'] ),
				__( 'WordPress does not use database jobs – WordPress jobs run through WP-Cron.', 'strona-dobra-kontrolki-bezpieczenstwa' ),
			);
			if ( $hidden ) {
				array_splice( $extra, 1, 0, array( self::sql_note() ) );
			}
			$findings[] = self::finding(
				'db_event',
				$r['EVENT_NAME'],
				$code . ' ' . $r['STATUS'],
				'red',
				__( 'Scheduled job in the database (EVENT)', 'strona-dobra-kontrolki-bezpieczenstwa' ),
				$r['INTERVAL_VALUE'] ? /* translators: %1$s: event name, %2$s: status, %3$s: interval value, %4$s: interval unit */ sprintf( __( 'Database job “%1$s” (%2$s, every %3$s %4$s)', 'strona-dobra-kontrolki-bezpieczenstwa' ), $r['EVENT_NAME'], $r['STATUS'], $r['INTERVAL_VALUE'], $r['INTERVAL_FIELD'] ) : /* translators: %1$s: event name, %2$s: status */ sprintf( __( 'Database job “%1$s” (%2$s)', 'strona-dobra-kontrolki-bezpieczenstwa' ), $r['EVENT_NAME'], $r['STATUS'] ),
				$extra,
				0,
				'db',
				$r['EVENT_DEFINITION'] . ' ' . $r['STATUS']
			);
		}

		$routines = $wpdb->get_results( 'SELECT ROUTINE_NAME, ROUTINE_TYPE, ROUTINE_DEFINITION, DEFINER, CREATED FROM information_schema.ROUTINES WHERE ROUTINE_SCHEMA = DATABASE()', ARRAY_A );
		foreach ( (array) $routines as $r ) {
			$code  = self::sql_excerpt( $r['ROUTINE_DEFINITION'], $hidden );
			$extra = array(
				/* translators: %s: SQL code */ sprintf( __( 'Body: %s', 'strona-dobra-kontrolki-bezpieczenstwa' ), $code ),
				$r['CREATED'] ? /* translators: %1$s: database user, %2$s: date */ sprintf( _x( 'Created by: %1$s, date: %2$s', 'routine', 'strona-dobra-kontrolki-bezpieczenstwa' ), $r['DEFINER'], $r['CREATED'] ) : /* translators: %s: database user */ sprintf( _x( 'Created by: %s', 'routine', 'strona-dobra-kontrolki-bezpieczenstwa' ), $r['DEFINER'] ),
				__( 'WordPress does not need it. If it does not come from a plugin or hosting you know, it is worth checking where it came from.', 'strona-dobra-kontrolki-bezpieczenstwa' ),
			);
			if ( $hidden ) {
				array_splice( $extra, 1, 0, array( self::sql_note() ) );
			}
			$findings[] = self::finding(
				'routine',
				$r['ROUTINE_NAME'],
				$r['ROUTINE_TYPE'] . ' ' . $code,
				'yellow',
				__( 'Procedure or function stored in the database', 'strona-dobra-kontrolki-bezpieczenstwa' ),
				'FUNCTION' === strtoupper( (string) $r['ROUTINE_TYPE'] ) ? /* translators: %s: function name */ sprintf( __( 'Function “%s”', 'strona-dobra-kontrolki-bezpieczenstwa' ), $r['ROUTINE_NAME'] ) : /* translators: %s: procedure name */ sprintf( __( 'Procedure “%s”', 'strona-dobra-kontrolki-bezpieczenstwa' ), $r['ROUTINE_NAME'] ),
				$extra,
				0,
				'db',
				$r['ROUTINE_TYPE'] . ' ' . $r['ROUTINE_DEFINITION']
			);
		}

		$readable = null !== $triggers && null !== $events && null !== $routines;
		$checks[] = array(
			'label' => __( 'Triggers, jobs (EVENT) and routines in the database', 'strona-dobra-kontrolki-bezpieczenstwa' ),
			'codes' => array( 'trigger', 'db_event', 'routine' ),
			'note'  => $readable
				? /* translators: %1$d: triggers, %2$d: jobs, %3$d: routines */ sprintf( __( 'triggers: %1$d, jobs: %2$d, routines: %3$d', 'strona-dobra-kontrolki-bezpieczenstwa' ), count( (array) $triggers ), count( (array) $events ), count( (array) $routines ) )
				: /* translators: %1$d: triggers, %2$d: jobs, %3$d: routines */ sprintf( __( 'triggers: %1$d, jobs: %2$d, routines: %3$d (the server did not allow reading some of them)', 'strona-dobra-kontrolki-bezpieczenstwa' ), count( (array) $triggers ), count( (array) $events ), count( (array) $routines ) ),
		);
	}

	/* ----- Wordfence (read-only access to its tables) ----- */

	private static function wf_table( $name ) {
		global $wpdb;
		$candidates = array();
		if ( class_exists( 'wfDB' ) && method_exists( 'wfDB', 'networkTable' ) ) {
			try {
				$candidates[] = (string) wfDB::networkTable( $name );
			} catch ( \Throwable $e ) {
				// We guess the name below.
			}
		}
		$candidates[] = $wpdb->base_prefix . $name;
		$candidates[] = $wpdb->base_prefix . strtolower( $name );
		foreach ( array_unique( $candidates ) as $table ) {
			if ( $wpdb->get_var( $wpdb->prepare( 'SHOW TABLES LIKE %s', $wpdb->esc_like( $table ) ) ) === $table ) {
				return $table;
			}
		}
		return null;
	}

	/** Wordfence stores IP addresses as 16 bytes (IPv4 as ::ffff:a.b.c.d). */
	private static function wf_ip( $binary ) {
		$binary = (string) $binary;
		if ( 16 === strlen( $binary ) && substr( $binary, 0, 12 ) === str_repeat( "\0", 10 ) . "\xff\xff" ) {
			$binary = substr( $binary, 12 );
		}
		if ( 4 !== strlen( $binary ) && 16 !== strlen( $binary ) ) {
			return '';
		}
		$ip = @inet_ntop( $binary ); // phpcs:ignore
		return $ip ? $ip : '';
	}

	private static function scan_wordfence( array &$findings, array &$checks, array $settings ) {
		global $wpdb;
		$wf  = array( 'available' => false );
		$log = self::wf_table( 'wfBlockedIPLog' );
		if ( ! $log ) {
			$checks[] = array( 'label' => 'Wordfence', 'codes' => array( 'wfissue', 'wf_login' ), 'note' => __( 'Wordfence tables not found – check skipped', 'strona-dobra-kontrolki-bezpieczenstwa' ) );
			return $wf;
		}
		$wf['available'] = true;

		// Summary of blocks from 7 days – the same groups as on the Wordfence dashboard.
		$since_day = (int) floor( ( time() - 7 * DAY_IN_SECONDS ) / DAY_IN_SECONDS );
		$groups    = array( 'complex' => array( 'fakegoogle', 'badpost', 'country', 'advanced', 'waf' ), 'brute' => array( 'throttle', 'brute' ), 'blacklist' => array( 'blacklist', 'manual' ) );
		$wf['blocks'] = array( 'complex' => 0, 'brute' => 0, 'blacklist' => 0 );
		foreach ( (array) $wpdb->get_results( $wpdb->prepare( 'SELECT blockType, SUM(blockCount) AS c FROM %i WHERE unixday >= %d GROUP BY blockType', $log, $since_day ), ARRAY_A ) as $r ) {
			foreach ( $groups as $group => $types ) {
				if ( in_array( (string) $r['blockType'], $types, true ) ) {
					$wf['blocks'][ $group ] += (int) $r['c'];
				}
			}
		}

		// Types of attacks stopped by the firewall (e.g. SQL injection, XSS).
		$wf['types'] = array();
		$hits        = self::wf_table( 'wfHits' );
		if ( $hits ) {
			$rows = $wpdb->get_results( $wpdb->prepare( "SELECT actionDescription AS d, COUNT(*) AS c FROM %i WHERE action IN ('blocked:waf','blocked:waf-always') AND attackLogTime > %f GROUP BY actionDescription ORDER BY c DESC LIMIT 6", $hits, (float) ( time() - 7 * DAY_IN_SECONDS ) ), ARRAY_A );
			foreach ( (array) $rows as $r ) {
				$wf['types'][] = array( self::plain( $r['d'] ) ?: __( 'no description', 'strona-dobra-kontrolki-bezpieczenstwa' ), (int) $r['c'] );
			}
		}

		// A successful login (WP Activity Log) from an address that Wordfence blocked – on the day of the first block or later.
		// One light per address and account: another account logging in from the same address lights up separately.
		$logins  = 0;
		$partial = false;
		if ( self::wsal_table_ok() ) {
			$window_day = (int) floor( ( time() - max( 1, (int) $settings['window_days'] ) * DAY_IN_SECONDS ) / DAY_IN_SECONDS );
			$blocked    = array();
			$block_rows = (array) $wpdb->get_results( $wpdb->prepare( 'SELECT IP, blockType, SUM(blockCount) AS c, MIN(unixday) AS d FROM %i WHERE unixday >= %d GROUP BY IP, blockType ORDER BY d DESC LIMIT 5001', $log, $window_day ), ARRAY_A );
			$partial    = count( $block_rows ) > 5000;
			foreach ( array_slice( $block_rows, 0, 5000 ) as $r ) {
				$ip = self::wf_ip( $r['IP'] );
				if ( '' === $ip ) {
					continue;
				}
				if ( ! isset( $blocked[ $ip ] ) ) {
					$blocked[ $ip ] = array( 'labels' => array(), 'day' => (int) $r['d'] );
				}
				$blocked[ $ip ]['day']      = min( $blocked[ $ip ]['day'], (int) $r['d'] );
				$blocked[ $ip ]['labels'][] = /* translators: %1$s: block type, %2$d: number of blocks, %3$s: date */ sprintf( __( '%1$s ×%2$d (since %3$s)', 'strona-dobra-kontrolki-bezpieczenstwa' ), $r['blockType'], (int) $r['c'], wp_date( 'Y-m-d', (int) $r['d'] * DAY_IN_SECONDS ) );
			}
			if ( $blocked ) {
				$db   = self::db();
				$t    = self::tables( $db );
				$rows = $db->get_results( $db->prepare( "SELECT id, created_on, client_ip, username, user_id, user_roles FROM `{$t['occ']}` WHERE alert_id = %d AND created_on >= %f ORDER BY created_on DESC, id DESC LIMIT 5000", self::LOGIN_OK, (float) ( $window_day * DAY_IN_SECONDS ) ), ARRAY_A );
				$seen = array();
				foreach ( (array) $rows as $r ) {
					$ip   = (string) $r['client_ip'];
					$uid  = (int) $r['user_id'];
					$pair = $ip . '/' . ( $uid ? $uid : (string) $r['username'] );
					if ( ! isset( $blocked[ $ip ] ) || isset( $seen[ $pair ] ) ) {
						continue;
					}
					$login_day = (int) floor( (float) $r['created_on'] / DAY_IN_SECONDS );
					if ( $login_day < $blocked[ $ip ]['day'] ) {
						continue; // The login came before Wordfence blocked this address for the first time.
					}
					$seen[ $pair ] = true;
					++$logins;
					$user  = self::user_label( $r );
					$extra = array(
						/* translators: %1$s: date and time, %2$d: log entry ID */ sprintf( __( 'Last successful login: %1$s (WP Activity Log entry ID %2$d)', 'strona-dobra-kontrolki-bezpieczenstwa' ), self::fmt_time( (float) $r['created_on'] ), (int) $r['id'] ),
						/* translators: %s: list of blocks */ sprintf( __( 'Wordfence blocks for this IP: %s', 'strona-dobra-kontrolki-bezpieczenstwa' ), implode( ', ', $blocked[ $ip ]['labels'] ) ),
					);
					if ( $login_day === $blocked[ $ip ]['day'] ) {
						$extra[] = __( 'The login was on the same day as the first block. Wordfence stores only the day of a block, so the login may also have come shortly before it.', 'strona-dobra-kontrolki-bezpieczenstwa' );
					}
					$extra[]    = __( 'If it was you (e.g. Wordfence blocked you after a few wrong passwords), mark it as reviewed.', 'strona-dobra-kontrolki-bezpieczenstwa' );
					$finding    = self::finding(
						'wf_login',
						$pair,
						$ip . ' | ' . $user,
						'red',
						__( 'Successful login from an IP address that Wordfence blocked', 'strona-dobra-kontrolki-bezpieczenstwa' ),
						/* translators: %1$s: user, %2$s: IP address */ sprintf( __( 'Successful login as %1$s from address %2$s', 'strona-dobra-kontrolki-bezpieczenstwa' ), '' !== $user ? $user : '?', $ip ),
						$extra,
						(float) $r['created_on'],
						'wf',
						$pair
					);
					$finding['ip']         = $ip;
					$finding['user']       = $user;
					$finding['legacy_acc'] = 'wf_login|' . str_replace( '|', '/', $ip ); // Version 1.7 – one light per address.
					$finding['legacy_fp']  = md5( $ip );
					$findings[]            = $finding;
				}
			}
		}

		// Unresolved issues from the Wordfence scanner (high and critical).
		$wf['issues'] = null;
		$issues_table = self::wf_table( 'wfIssues' );
		if ( $issues_table ) {
			$wf['issues'] = (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM %i WHERE status = 'new'", $issues_table ) );
			$rows         = $wpdb->get_results( $wpdb->prepare( "SELECT id, time, severity, type, shortMsg, longMsg FROM %i WHERE status = 'new' AND severity >= 75 ORDER BY severity DESC, time DESC LIMIT 30", $issues_table ), ARRAY_A );
			foreach ( (array) $rows as $r ) {
				$long = self::plain( $r['longMsg'] );
				if ( function_exists( 'mb_strlen' ) && mb_strlen( $long ) > 400 ) {
					$long = mb_substr( $long, 0, 400 ) . '…';
				}
				$findings[] = self::finding(
					'wfissue',
					(int) $r['id'],
					$r['shortMsg'] . ' | ' . (int) $r['severity'],
					(int) $r['severity'] >= 100 ? 'red' : 'yellow',
					(int) $r['severity'] >= 100 ? __( 'Problem found by the Wordfence scanner (critical)', 'strona-dobra-kontrolki-bezpieczenstwa' ) : __( 'Problem found by the Wordfence scanner (high)', 'strona-dobra-kontrolki-bezpieczenstwa' ),
					self::plain( $r['shortMsg'] ),
					array_filter( array( $long, /* translators: %s: issue type */ sprintf( __( 'Type: %s', 'strona-dobra-kontrolki-bezpieczenstwa' ), $r['type'] ), __( 'Details and fix: Wordfence → Scan.', 'strona-dobra-kontrolki-bezpieczenstwa' ) ) ),
					(float) $r['time'],
					'wf'
				);
			}
		}

		$checks[] = array(
			'label'   => __( 'Wordfence: scanner and logins from blocked IP addresses', 'strona-dobra-kontrolki-bezpieczenstwa' ),
			'codes'   => array( 'wfissue', 'wf_login' ),
			'note'    => /* translators: %1$s: number of issues or ?, %2$d: number of logins */ sprintf( __( 'open scanner issues: %1$s, logins from blocked IPs: %2$d', 'strona-dobra-kontrolki-bezpieczenstwa' ), null === $wf['issues'] ? '?' : (int) $wf['issues'], $logins ) . ( $partial ? /* translators: keep the leading comma and space */ __( ', only the most recent blocks were compared', 'strona-dobra-kontrolki-bezpieczenstwa' ) : '' ),
			'partial' => $partial,
		);
		return $wf;
	}

	/* ---------------------------------------------------------------------
	 * CERT Polska (moje.cert.pl): results of scanning from the outside and password leaks.
	 * Off until an administrator turns it on and provides an API token. Read-only (GET requests),
	 * only to moje.cert.pl, at most every 6 hours (from the hourly job) or after clicking "Fetch now".
	 * CERT receives the token, the domain name and the organization ID. From leaks the plugin takes only
	 * their number and date – never e-mail addresses or passwords.
	 * ------------------------------------------------------------------- */

	/** API token from the KONTROLKI_CERT_TOKEN constant in wp-config.php. The plugin does not store it in the database. */
	private static function cert_token() {
		return defined( 'KONTROLKI_CERT_TOKEN' ) && is_string( KONTROLKI_CERT_TOKEN ) ? trim( (string) preg_replace( '/^\\s*Token\\s+/i', '', KONTROLKI_CERT_TOKEN ) ) : '';
	}

	/** The line to paste into wp-config.php. */
	private static function cert_config_line() {
		return sprintf( "define( 'KONTROLKI_CERT_TOKEN', '%s' );", /* translators: placeholder in a line of PHP code; letters, digits and hyphens only */ __( 'paste-token-here', 'strona-dobra-kontrolki-bezpieczenstwa' ) );
	}

	/** Just the domain name, lowercase, without http://, path and "www.". Empty text when it is not a domain. */
	private static function clean_domain( $text ) {
		$text = strtolower( trim( (string) $text ) );
		$text = (string) preg_replace( '#^[a-z][a-z0-9+.-]*://#', '', $text );
		$text = (string) preg_replace( '#[/:?\#].*$#', '', $text );
		$text = (string) preg_replace( '/^www\./', '', $text );
		return preg_match( '/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}$/', $text ) ? $text : '';
	}

	private static function clean_org( $text ) {
		return substr( (string) preg_replace( '/[^A-Za-z0-9_-]/', '', (string) $text ), 0, 100 );
	}

	/** Domain to check: from the settings or the address of this site. */
	private static function cert_domain( array $settings ) {
		$domain = self::clean_domain( $settings['cert_domain'] );
		return '' !== $domain ? $domain : self::clean_domain( (string) wp_parse_url( home_url(), PHP_URL_HOST ) );
	}

	/** Data last fetched from moje.cert.pl (stored in the database, without connecting). */
	public static function cert_data() {
		$data = get_option( self::OPT_CERT );
		return is_array( $data ) ? $data : array();
	}

	private static function cert_time( $value ) {
		$time = is_string( $value ) && '' !== $value ? strtotime( $value ) : false;
		return $time ? (int) $time : 0;
	}

	private static function clip( $text, $max ) {
		$text = (string) $text;
		if ( function_exists( 'mb_strlen' ) && mb_strlen( $text ) > $max ) {
			return rtrim( mb_substr( $text, 0, $max - 1 ) ) . '…';
		}
		return $text;
	}

	/** Next page of results – only if it is still a moje.cert.pl API address (the token must not go anywhere else). */
	private static function cert_next( $url ) {
		$url = is_string( $url ) ? $url : '';
		if ( 0 === strpos( $url, 'http://moje.cert.pl/' ) ) {
			$url = 'https://' . substr( $url, 7 );
		}
		return 0 === strpos( $url, self::CERT_API ) ? $url : '';
	}

	/** One GET request. Returns array( HTTP code, response ) or array( 0, connection error description ). */
	private static function cert_get( $path, array $query, $token ) {
		// All requests of one fetch together take at most about 45 seconds – the hourly job must not hang.
		if ( self::$cert_started && time() - self::$cert_started > 45 ) {
			return array( 0, __( 'time limit for this fetch exceeded', 'strona-dobra-kontrolki-bezpieczenstwa' ) );
		}
		$url = 0 === strpos( $path, self::CERT_API ) ? $path : self::CERT_API . ltrim( $path, '/' );
		if ( $query ) {
			$url = add_query_arg( array_map( 'rawurlencode', $query ), $url );
		}
		$response = wp_safe_remote_get(
			$url,
			array(
				'timeout'             => 10,
				'limit_response_size' => MB_IN_BYTES, // A page of results is a few kilobytes – more is not a CERT response.
				'redirection'         => 0, // No redirects: the token goes only to the API address.
				'user-agent'          => 'Kontrolki-bezpieczenstwa/' . self::VERSION,
				'headers'             => array(
					'Authorization' => 'Token ' . $token,
					'Accept'        => 'application/json',
				),
			)
		);
		if ( is_wp_error( $response ) ) {
			return array( 0, $response->get_error_message() );
		}
		return array( (int) wp_remote_retrieve_response_code( $response ), json_decode( (string) wp_remote_retrieve_body( $response ), true ) );
	}

	/** An understandable error description: array( code, text ). */
	private static function cert_error( $code, $body, $what ) {
		if ( 0 === $code ) {
			return array( 'net', is_string( $body ) && '' !== $body ? /* translators: %s: connection error message */ sprintf( __( 'Could not connect to moje.cert.pl (%s). The plugin will try again later.', 'strona-dobra-kontrolki-bezpieczenstwa' ), self::clip( $body, 200 ) ) : __( 'Could not connect to moje.cert.pl. The plugin will try again later.', 'strona-dobra-kontrolki-bezpieczenstwa' ) );
		}
		if ( 401 === $code || 403 === $code ) {
			return array( 'auth', /* translators: %d: HTTP status code */ sprintf( __( 'moje.cert.pl did not accept the token (code %d). The token may have expired or been deleted – create a new one in moje.cert.pl → Your API tokens and replace it in the wp-config.php file.', 'strona-dobra-kontrolki-bezpieczenstwa' ), $code ) );
		}
		if ( 404 === $code ) {
			return array( 'notfound', /* translators: %s: what was requested, e.g. domain stronadobra.pl */ sprintf( __( 'moje.cert.pl does not know: %s. Check the domain and the organization ID in the settings.', 'strona-dobra-kontrolki-bezpieczenstwa' ), $what ) );
		}
		$detail = ( is_array( $body ) && isset( $body['detail'] ) && is_scalar( $body['detail'] ) ) ? ' ' . rtrim( self::clip( self::plain( (string) $body['detail'] ), 200 ), '.' ) . '.' : '';
		return array( 'http', /* translators: %1$d: HTTP status code, %2$s: details from the server (may be empty) */ sprintf( __( 'moje.cert.pl responded with code %1$d.%2$s The plugin will try again later.', 'strona-dobra-kontrolki-bezpieczenstwa' ), $code, $detail ) );
	}

	private static function cert_fail( array $data, array $error ) {
		$data['code']  = (string) $error[0];
		$data['error'] = (string) $error[1];
		update_option( self::OPT_CERT, $data, false );
		return $data;
	}

	/** When the current fetch started (for the time limit in cert_get()). */
	private static $cert_started = 0;

	/** Whether stored CERT data belong to the domain and organization now in the settings. */
	private static function cert_matches( array $data, array $settings ) {
		$org = self::clean_org( $settings['cert_org'] );
		return isset( $data['domain'] ) && (string) $data['domain'] === self::cert_domain( $settings )
			&& ( '' === $org || ( isset( $data['org'] ) && (string) $data['org'] === $org ) );
	}

	/** Fetches the domain data, scan results and number of leaks from moje.cert.pl and stores them in the database. */
	public static function cert_fetch() {
		$settings = self::settings();
		$old      = self::cert_data();
		if ( empty( $settings['cert_on'] ) ) {
			return $old;
		}
		self::$cert_started = time();
		$token  = self::cert_token();
		$domain = self::cert_domain( $settings );
		// Data fetched for another domain or organization are not kept – not even when this fetch fails.
		$data   = array_merge( self::cert_matches( $old, $settings ) ? $old : array(), array( 'tried' => time(), 'domain' => $domain, 'code' => '', 'error' => '' ) );
		if ( '' === $token ) {
			return self::cert_fail( $data, array( 'token', __( 'There is no API token. Create it in moje.cert.pl → Your API tokens and add it to the wp-config.php file (instructions in the plugin settings).', 'strona-dobra-kontrolki-bezpieczenstwa' ) ) );
		}
		if ( '' === $domain ) {
			return self::cert_fail( $data, array( 'domain', __( 'The domain name cannot be read. Enter it in the settings, e.g. mysite.com.', 'strona-dobra-kontrolki-bezpieczenstwa' ) ) );
		}

		// Organization: from the settings or the one the domain belongs to in moje.cert.pl.
		$org      = self::clean_org( $settings['cert_org'] );
		$org_name = '';
		if ( '' === $org ) {
			list( $code, $body ) = self::cert_get( 'organizations/', array( 'domain' => $domain ), $token );
			if ( 200 !== $code ) {
				return self::cert_fail( $data, self::cert_error( $code, $body, __( 'list of organizations', 'strona-dobra-kontrolki-bezpieczenstwa' ) ) );
			}
			$orgs = ( is_array( $body ) && isset( $body['results'] ) && is_array( $body['results'] ) ) ? $body['results'] : array();
			if ( ! $orgs ) {
				list( $code, $body ) = self::cert_get( 'organizations/', array(), $token );
				$orgs = ( 200 === $code && is_array( $body ) && isset( $body['results'] ) && is_array( $body['results'] ) ) ? $body['results'] : array();
			}
			$orgs = array_values( array_filter( $orgs, function ( $o ) {
				return is_array( $o ) && ! empty( $o['slug'] ) && is_scalar( $o['slug'] );
			} ) );
			if ( 1 !== count( $orgs ) ) {
				return self::cert_fail(
					$data,
					array(
						'org',
						$orgs
							? /* translators: %1$s: domain, %2$s: list of organization IDs */ sprintf( __( 'Several organizations belong to the moje.cert.pl account. Enter in the settings the ID of the one %1$s belongs to: %2$s.', 'strona-dobra-kontrolki-bezpieczenstwa' ), $domain, implode( ', ', array_map( 'strval', wp_list_pluck( $orgs, 'slug' ) ) ) )
							: /* translators: %s: domain */ sprintf( __( 'There is no organization with the domain %s in the moje.cert.pl account. Add the domain in moje.cert.pl or correct it in the settings.', 'strona-dobra-kontrolki-bezpieczenstwa' ), $domain ),
					)
				);
			}
			$org      = self::clean_org( $orgs[0]['slug'] );
			$org_name = isset( $orgs[0]['name'] ) && is_scalar( $orgs[0]['name'] ) ? self::clip( (string) $orgs[0]['name'], 150 ) : '';
		} elseif ( isset( $old['org'], $old['org_name'] ) && $old['org'] === $org ) {
			$org_name = (string) $old['org_name'];
		}

		$base                = 'organizations/' . rawurlencode( $org ) . '/domains/' . rawurlencode( $domain ) . '/';
		list( $code, $body ) = self::cert_get( $base, array(), $token );
		if ( 200 !== $code || ! is_array( $body ) ) {
			return self::cert_fail( $data, self::cert_error( $code, $body, /* translators: %1$s: domain, %2$s: organization ID */ sprintf( __( 'domain %1$s in organization %2$s', 'strona-dobra-kontrolki-bezpieczenstwa' ), $domain, $org ) ) );
		}
		$d    = ( isset( $body['domain'] ) && is_array( $body['domain'] ) ) ? $body['domain'] : array();
		$scan = ( isset( $d['last_scan'] ) && is_array( $d['last_scan'] ) ) ? $d['last_scan'] : ( ( isset( $body['last_scan'] ) && is_array( $body['last_scan'] ) ) ? $body['last_scan'] : array() );
		$leak = ( isset( $d['leak_data'] ) && is_array( $d['leak_data'] ) ) ? $d['leak_data'] : ( ( isset( $body['leak_data'] ) && is_array( $body['leak_data'] ) ) ? $body['leak_data'] : array() );
		// Field names only, without values – if CERT changed its response, it shows on the plugin page.
		$keys          = function ( $a ) {
			return $a ? implode( ', ', array_map( 'strval', array_keys( $a ) ) ) : __( 'none', 'strona-dobra-kontrolki-bezpieczenstwa' );
		};
		$data['shape'] = self::clip( /* translators: %1$s, %2$s, %3$s: lists of field names; do not translate "domain" and "last_scan" */ sprintf( __( 'response: %1$s · domain: %2$s · last_scan: %3$s', 'strona-dobra-kontrolki-bezpieczenstwa' ), $keys( $body ), $keys( $d ), $keys( $scan ) ), 400 );
		$info = array(
			'scan_on'     => ! empty( $body['scan'] ),
			'verified'    => ! empty( $body['verified'] ),
			'scan_start'  => self::cert_time( isset( $scan['creation_time'] ) ? $scan['creation_time'] : '' ),
			'scan_end'    => ! empty( $scan['is_finished'] ) || ! empty( $scan['finish_time'] ) ? self::cert_time( isset( $scan['finish_time'] ) ? $scan['finish_time'] : '' ) : 0,
			'leak_count'  => isset( $leak['count'] ) ? max( 0, (int) $leak['count'] ) : 0,
			'leak_latest' => isset( $leak['latest_date'] ) && is_string( $leak['latest_date'] ) ? self::clip( $leak['latest_date'], 30 ) : '',
		);

		// Scan results, the most serious first. We skip the ones someone marked as ignored in moje.cert.pl.
		$results = array();
		$ignored = 0;
		$next    = $base . 'results/';
		$query   = array( 'ordering' => '-severity' );
		for ( $page = 0; $page < 10 && '' !== $next; $page++ ) {
			list( $code, $body ) = self::cert_get( $next, $query, $token );
			if ( $page > 0 && 0 === $code ) {
				break; // A later page did not arrive (e.g. the time limit) – what was fetched is kept and marked as incomplete.
			}
			if ( 200 !== $code || ! is_array( $body ) ) {
				return self::cert_fail( $data, self::cert_error( $code, $body, /* translators: %s: domain */ sprintf( __( 'scan results of domain %s', 'strona-dobra-kontrolki-bezpieczenstwa' ), $domain ) ) );
			}
			if ( ! isset( $body['results'] ) || ! is_array( $body['results'] ) ) {
				// Without the list it is unknown whether there are any results – the earlier ones are not deleted.
				return self::cert_fail( $data, array( 'shape', __( 'moje.cert.pl returned an unexpected response (without a list of results). The plugin will try again later.', 'strona-dobra-kontrolki-bezpieczenstwa' ) ) );
			}
			foreach ( $body['results'] as $r ) {
				if ( ! is_array( $r ) || empty( $r['uuid'] ) || ! is_scalar( $r['uuid'] ) ) {
					continue;
				}
				if ( ! empty( $r['is_ignored'] ) ) {
					++$ignored;
					continue;
				}
				$more = array();
				foreach ( ( isset( $r['additional_info'] ) && is_array( $r['additional_info'] ) ) ? $r['additional_info'] : array() as $line ) {
					if ( is_scalar( $line ) && '' !== self::plain( (string) $line ) && count( $more ) < 8 ) {
						$more[] = self::clip( self::plain( (string) $line ), 300 );
					}
				}
				$severity = isset( $r['severity'] ) && is_scalar( $r['severity'] ) ? strtolower( (string) $r['severity'] ) : '';
				if ( ! in_array( $severity, array( 'low', 'medium', 'high' ), true ) ) {
					// An unknown level (e.g. a new one in the API) is shown, not hidden among the "low" ones.
					$more[]   = /* translators: %s: severity level from moje.cert.pl */ sprintf( __( 'Unknown severity in moje.cert.pl: “%s” – shown as medium.', 'strona-dobra-kontrolki-bezpieczenstwa' ), self::clip( '' !== $severity ? $severity : '?', 30 ) );
					$severity = 'medium';
				}
				$results[] = array(
					'uuid'      => self::clip( (string) $r['uuid'], 64 ),
					'severity'  => $severity,
					'target'    => isset( $r['target'] ) && is_scalar( $r['target'] ) ? self::clip( self::plain( (string) $r['target'] ), 200 ) : '',
					'type'      => isset( $r['report_type'] ) && is_scalar( $r['report_type'] ) ? self::clip( self::plain( (string) $r['report_type'] ), 100 ) : '',
					'time'      => self::cert_time( isset( $r['timestamp'] ) ? $r['timestamp'] : '' ),
					'confirmed' => self::cert_time( isset( $r['last_confirmed_by_rescan_at'] ) ? $r['last_confirmed_by_rescan_at'] : '' ),
					'rescan'    => ! empty( $r['in_rescan'] ),
					'text'      => isset( $r['html'] ) && is_string( $r['html'] ) ? self::clip( self::plain( $r['html'] ), 600 ) : '',
					'info'      => $more,
				);
			}
			$next  = self::cert_next( isset( $body['next'] ) ? $body['next'] : '' );
			$query = array(); // The next page address already has all the parameters.
		}

		$data['org']       = $org;
		$data['org_name']  = $org_name;
		$data['info']      = $info;
		$data['results']   = $results;
		$data['ignored']   = $ignored;
		$data['truncated'] = '' !== $next;
		$data['ok']        = time();
		$data['code']      = '';
		$data['error']     = '';
		update_option( self::OPT_CERT, $data, false );
		return $data;
	}

	/** From the hourly job: fetches the data if the connection is on and enough time has passed since the last attempt. */
	private static function cert_maybe_fetch() {
		if ( empty( self::settings()['cert_on'] ) ) {
			return;
		}
		$data  = self::cert_data();
		$every = ! empty( $data['error'] ) ? 2 * HOUR_IN_SECONDS : self::CERT_EVERY;
		if ( empty( $data['tried'] ) || time() - (int) $data['tried'] >= $every ) {
			self::cert_fetch();
		}
	}

	/** Connection problems – at the top of the page, like other notes about how the lights work. */
	private static function cert_health( array $settings ) {
		if ( empty( $settings['cert_on'] ) ) {
			return array();
		}
		if ( '' === self::cert_token() ) {
			return array( array( 'yellow', 'cert_token', __( 'The connection with CERT Polska is on, but there is no API token in the wp-config.php file. Create it in moje.cert.pl → Your API tokens and add it to the wp-config.php file (instructions in the plugin settings).', 'strona-dobra-kontrolki-bezpieczenstwa' ) ) );
		}
		$data     = self::cert_data();
		$problems = array();
		if ( ! empty( $data['error'] ) ) {
			$since_ok = ! empty( $data['ok'] ) ? time() - (int) $data['ok'] : PHP_INT_MAX;
			// A temporary lack of connection is not a problem; a wrong token, domain or organization is.
			if ( in_array( (string) $data['code'], array( 'auth', 'notfound', 'org', 'domain', 'token' ), true ) || $since_ok > 2 * DAY_IN_SECONDS ) {
				$problems[] = array( 'yellow', 'cert_error', ! empty( $data['ok'] ) ? /* translators: %1$s: error description, %2$s: time span */ sprintf( __( 'Could not fetch data from CERT Polska: %1$s Last successful fetch: %2$s ago.', 'strona-dobra-kontrolki-bezpieczenstwa' ), $data['error'], human_time_diff( (int) $data['ok'] ) ) : /* translators: %s: error description */ sprintf( __( 'Could not fetch data from CERT Polska: %s', 'strona-dobra-kontrolki-bezpieczenstwa' ), $data['error'] ) );
			}
		} elseif ( ! empty( $data['ok'] ) && empty( $data['info']['scan_on'] ) ) {
			$problems[] = array( 'info', 'cert_noscan', /* translators: %s: domain */ sprintf( __( 'Scanning of the domain %s in moje.cert.pl is off, so there will be no new results. It can be turned on in moje.cert.pl.', 'strona-dobra-kontrolki-bezpieczenstwa' ), $data['domain'] ) );
		}
		return $problems;
	}

	/** Lights from the last fetched CERT data: high – red, medium and leaks – yellow, low only on the list. */
	private static function scan_cert( array &$findings, array &$checks, array $settings ) {
		if ( empty( $settings['cert_on'] ) ) {
			return;
		}
		$label = __( 'CERT Polska: results of scanning from the outside and password leaks', 'strona-dobra-kontrolki-bezpieczenstwa' );
		$data  = self::cert_data();
		if ( empty( $data['ok'] ) || ! self::cert_matches( $data, $settings ) ) {
			$checks[] = array( 'label' => $label, 'codes' => array( 'cert', 'cert_leak' ), 'note' => __( 'no data fetched from moje.cert.pl yet', 'strona-dobra-kontrolki-bezpieczenstwa' ) );
			return;
		}
		$domain = (string) $data['domain'];
		$low    = 0;
		foreach ( (array) $data['results'] as $r ) {
			if ( 'low' === $r['severity'] ) {
				++$low;
				continue;
			}
			$high  = 'high' === $r['severity'];
			// Title: the first sentence of the moje.cert.pl description (the full description is in the details).
			$first = '' !== $r['text'] ? rtrim( trim( (string) strtok( $r['text'], '·' ) ), '. ' ) : '';
			$extra = array_filter(
				array(
					'' !== $r['text'] ? /* translators: %s: description */ sprintf( __( 'Description from moje.cert.pl: %s', 'strona-dobra-kontrolki-bezpieczenstwa' ), $r['text'] ) : '',
					'' !== $r['target'] ? /* translators: %s: scanned address */ sprintf( __( 'Address: %s', 'strona-dobra-kontrolki-bezpieczenstwa' ), $r['target'] ) : '',
					$r['info'] ? /* translators: %s: additional information */ sprintf( __( 'Details: %s', 'strona-dobra-kontrolki-bezpieczenstwa' ), implode( '; ', $r['info'] ) ) : '',
					'' !== $r['type'] ? /* translators: %s: report type */ sprintf( __( 'Report type: %s', 'strona-dobra-kontrolki-bezpieczenstwa' ), $r['type'] ) : '',
					$r['confirmed'] ? /* translators: %s: date and time */ sprintf( __( 'CERT confirmed it again: %s', 'strona-dobra-kontrolki-bezpieczenstwa' ), self::fmt_time( $r['confirmed'] ) ) : '',
					$r['rescan'] ? __( 'CERT is checking it again right now.', 'strona-dobra-kontrolki-bezpieczenstwa' ) : '',
					/* translators: %s: domain */ sprintf( __( 'How to fix it and how to ask for a recheck: moje.cert.pl → scan results of domain %s.', 'strona-dobra-kontrolki-bezpieczenstwa' ), $domain ),
					__( 'The light will go off by itself when CERT stops reporting it. If the report does not concern your site, mark it as reviewed here or as ignored in moje.cert.pl.', 'strona-dobra-kontrolki-bezpieczenstwa' ),
				)
			);
			$findings[] = self::finding(
				'cert',
				$r['uuid'],
				$r['uuid'] . '|' . $r['severity'],
				$high ? 'red' : 'yellow',
				$high ? __( 'CERT Polska: vulnerability found by scanning from the outside (high)', 'strona-dobra-kontrolki-bezpieczenstwa' ) : __( 'CERT Polska: vulnerability found by scanning from the outside (medium)', 'strona-dobra-kontrolki-bezpieczenstwa' ),
				'' !== $first ? self::clip( $first, 160 ) : ( '' !== $r['type'] ? $r['type'] : /* translators: %s: report ID */ sprintf( __( 'report %s', 'strona-dobra-kontrolki-bezpieczenstwa' ), $r['uuid'] ) ),
				array_values( $extra ),
				$r['time'],
				'cert'
			);
		}

		$leaks = (int) $data['info']['leak_count'];
		if ( $leaks > 0 ) {
			$latest     = (string) $data['info']['leak_latest'];
			$findings[] = self::finding(
				'cert_leak',
				$domain,
				$latest,
				'yellow',
				__( 'CERT Polska: e-mail addresses from your domain in password leaks', 'strona-dobra-kontrolki-bezpieczenstwa' ),
				'' !== $latest ? /* translators: %1$s: domain, %2$d: number of leaks, %3$s: date */ sprintf( __( 'Password leaks with addresses in the domain %1$s: %2$d (the newest from %3$s)', 'strona-dobra-kontrolki-bezpieczenstwa' ), $domain, $leaks, $latest ) : /* translators: %1$s: domain, %2$d: number of leaks */ sprintf( __( 'Password leaks with addresses in the domain %1$s: %2$d', 'strona-dobra-kontrolki-bezpieczenstwa' ), $domain, $leaks ),
				array(
					/* translators: %s: domain */ sprintf( __( 'CERT Polska found logins and passwords for e-mail addresses in the domain %s in leaks from other services. It does not mean that someone broke into this site.', 'strona-dobra-kontrolki-bezpieczenstwa' ), $domain ),
					__( 'The list of addresses is in moje.cert.pl → Leaks. The plugin deliberately does not fetch addresses or passwords – only their number and date.', 'strona-dobra-kontrolki-bezpieczenstwa' ),
					__( 'What to do: the people on this list should change their password – on this site, in their e-mail and everywhere they used the same one.', 'strona-dobra-kontrolki-bezpieczenstwa' ),
					__( 'After it is marked as reviewed, the light comes on again only with a new leak.', 'strona-dobra-kontrolki-bezpieczenstwa' ),
				),
				self::cert_time( $latest ),
				'cert'
			);
		}

		$note = array();
		$info = (array) $data['info'];
		$note[] = ! empty( $info['scan_end'] ) ? /* translators: %s: date and time */ sprintf( __( 'last scan: %s', 'strona-dobra-kontrolki-bezpieczenstwa' ), self::fmt_time( $info['scan_end'] ) ) : ( ! empty( $info['scan_start'] ) ? /* translators: %s: date and time */ sprintf( __( 'scan in progress since %s', 'strona-dobra-kontrolki-bezpieczenstwa' ), self::fmt_time( $info['scan_start'] ) ) : __( 'the domain has not been scanned yet', 'strona-dobra-kontrolki-bezpieczenstwa' ) );
		$note[] = /* translators: %d: number of low-severity reports */ sprintf( __( 'low (for information only): %d', 'strona-dobra-kontrolki-bezpieczenstwa' ), $low );
		$note[] = /* translators: %s: date and time */ sprintf( __( 'fetched: %s', 'strona-dobra-kontrolki-bezpieczenstwa' ), self::fmt_time( $data['ok'] ) );
		if ( ! empty( $data['truncated'] ) ) {
			$note[] = __( 'not all results were fetched', 'strona-dobra-kontrolki-bezpieczenstwa' );
		}
		$checks[] = array( 'label' => $label, 'codes' => array( 'cert', 'cert_leak' ), 'note' => implode( ' · ', $note ), 'partial' => ! empty( $data['truncated'] ) );
	}

	/**
	 * When CERT last scanned: the end of the last scan, and if the API does not give it – its start
	 * or the newest date of the reports. Returns array( time, kind: end, start, result or empty ).
	 */
	private static function cert_scan_time( array $data ) {
		$info = isset( $data['info'] ) ? (array) $data['info'] : array();
		if ( ! empty( $info['scan_end'] ) ) {
			return array( (int) $info['scan_end'], 'end' );
		}
		if ( ! empty( $info['scan_start'] ) ) {
			return array( (int) $info['scan_start'], 'start' );
		}
		$latest = 0;
		foreach ( isset( $data['results'] ) ? (array) $data['results'] : array() as $r ) {
			$latest = max( $latest, (int) $r['time'], (int) $r['confirmed'] );
		}
		return array( $latest, $latest ? 'result' : '' );
	}

	private static function cert_scan_text( array $data ) {
		list( $time, $kind ) = self::cert_scan_time( $data );
		if ( ! $time ) {
			return __( 'CERT did not provide the scan date.', 'strona-dobra-kontrolki-bezpieczenstwa' );
		}
		$when = /* translators: %1$s: date and time, %2$s: time span */ sprintf( __( '%1$s (%2$s ago)', 'strona-dobra-kontrolki-bezpieczenstwa' ), wp_date( 'j F Y, H:i', $time ), human_time_diff( $time ) );
		if ( 'end' === $kind ) {
			return /* translators: %s: date and time */ sprintf( __( 'Last scan finished: %s.', 'strona-dobra-kontrolki-bezpieczenstwa' ), $when );
		}
		return 'start' === $kind ? /* translators: %s: date and time */ sprintf( __( 'Last scan started: %s.', 'strona-dobra-kontrolki-bezpieczenstwa' ), $when ) : /* translators: %s: date and time */ sprintf( __( 'CERT did not provide the scan date – the newest report is from %s.', 'strona-dobra-kontrolki-bezpieczenstwa' ), $when );
	}

	/**
	 * The "CERT Polska scan" row for the "Security status" list: array( name, green/yellow/red, value, hint ).
	 * Null when the connection with CERT is off. Public – the Matrix panel uses it too.
	 */
	public static function cert_status() {
		if ( empty( self::settings()['cert_on'] ) ) {
			return null;
		}
		$data = self::cert_data();
		if ( empty( $data['ok'] ) ) {
			return ! empty( $data['error'] )
				? array( __( 'CERT Polska scan', 'strona-dobra-kontrolki-bezpieczenstwa' ), 'yellow', __( 'fetch error', 'strona-dobra-kontrolki-bezpieczenstwa' ), (string) $data['error'] )
				: array( __( 'CERT Polska scan', 'strona-dobra-kontrolki-bezpieczenstwa' ), 'yellow', __( 'no data', 'strona-dobra-kontrolki-bezpieczenstwa' ), __( 'Data from moje.cert.pl will be fetched within an hour or after clicking “Fetch now” on the plugin page.', 'strona-dobra-kontrolki-bezpieczenstwa' ) );
		}
		$count = array( 'high' => 0, 'medium' => 0, 'low' => 0 );
		foreach ( (array) $data['results'] as $r ) {
			++$count[ $r['severity'] ];
		}
		list( $time, $kind ) = self::cert_scan_time( $data );
		$value = $time ? /* translators: %1$s: date, %2$s: time span */ sprintf( __( '%1$s · %2$s ago', 'strona-dobra-kontrolki-bezpieczenstwa' ), wp_date( /* translators: short date format, see https://www.php.net/manual/datetime.format.php */ __( 'M j, Y', 'strona-dobra-kontrolki-bezpieczenstwa' ), $time ), human_time_diff( $time ) ) : __( 'no date', 'strona-dobra-kontrolki-bezpieczenstwa' );
		$hint  = array();
		if ( 'end' !== $kind ) {
			$hint[] = self::cert_scan_text( $data );
		}
		$hint[] = /* translators: %1$d, %2$d, %3$d: number of high, medium and low reports */ sprintf( __( 'Open reports: high %1$d, medium %2$d, low %3$d.', 'strona-dobra-kontrolki-bezpieczenstwa' ), $count['high'], $count['medium'], $count['low'] );
		if ( ! empty( $data['info']['leak_count'] ) ) {
			$hint[] = /* translators: %d: number of leaks */ sprintf( __( 'Password leaks with addresses in the domain: %d.', 'strona-dobra-kontrolki-bezpieczenstwa' ), (int) $data['info']['leak_count'] );
		}
		if ( ! empty( $data['error'] ) ) {
			$hint[] = /* translators: %s: error description */ sprintf( __( 'The last fetch failed: %s', 'strona-dobra-kontrolki-bezpieczenstwa' ), $data['error'] );
		}
		$hint[] = __( 'Details on the plugin page and in moje.cert.pl.', 'strona-dobra-kontrolki-bezpieczenstwa' );
		$level  = $count['high'] ? 'red' : ( ( $count['medium'] || ! empty( $data['info']['leak_count'] ) || ! empty( $data['error'] ) ) ? 'yellow' : 'green' );
		return array( __( 'CERT Polska scan', 'strona-dobra-kontrolki-bezpieczenstwa' ), $level, $value, implode( ' ', $hint ) );
	}

	/** The "CERT Polska" section on the plugin page (only when the connection is on). */
	private static function render_cert_section( array $settings, $post_url ) {
		if ( empty( $settings['cert_on'] ) ) {
			return;
		}
		$data = self::cert_data();
		echo '<h2>CERT Polska</h2>';
		echo '<form method="post" action="' . esc_url( $post_url ) . '" class="lampki-actions">';
		wp_nonce_field( 'kontrolki_cert' );
		echo '<input type="hidden" name="action" value="kontrolki_cert"><button class="button">' . esc_html__( 'Fetch now from moje.cert.pl', 'strona-dobra-kontrolki-bezpieczenstwa' ) . '</button>';
		echo '<span class="lampki-muted">' . ( ! empty( $data['ok'] ) ? esc_html( /* translators: %1$s: date and time, %2$s: time span */ sprintf( __( 'Last fetch: %1$s (%2$s ago). Automatically every 6 hours.', 'strona-dobra-kontrolki-bezpieczenstwa' ), self::fmt_time( $data['ok'] ), human_time_diff( (int) $data['ok'] ) ) ) : esc_html__( 'No data fetched yet.', 'strona-dobra-kontrolki-bezpieczenstwa' ) ) . '</span></form>';
		if ( ! empty( $data['error'] ) ) {
			echo '<div class="lampki-health lampki-yellow"><span class="lampki-dot" aria-hidden="true"></span><div><strong>' . esc_html__( 'Note:', 'strona-dobra-kontrolki-bezpieczenstwa' ) . ' </strong>' . esc_html( /* translators: %1$s: date and time, %2$s: error description */ sprintf( __( 'Last attempt (%1$s): %2$s', 'strona-dobra-kontrolki-bezpieczenstwa' ), self::fmt_time( $data['tried'] ), $data['error'] ) ) . '</div></div>';
		}
		if ( empty( $data['ok'] ) ) {
			return;
		}
		$info  = (array) $data['info'];
		$count = array( 'high' => 0, 'medium' => 0, 'low' => 0 );
		$low   = array();
		foreach ( (array) $data['results'] as $r ) {
			++$count[ $r['severity'] ];
			if ( 'low' === $r['severity'] ) {
				$low[] = $r;
			}
		}
		$scan_text = self::cert_scan_text( $data );
		$org_part  = '' !== (string) $data['org_name'] ? /* translators: %s: organization name; keep the leading space and dot */ sprintf( __( ' · organization: %s', 'strona-dobra-kontrolki-bezpieczenstwa' ), $data['org_name'] ) : '';
		echo '<p>' . wp_kses_post( /* translators: %1$s: domain in bold, %2$s: organization part (may be empty) */ sprintf( __( 'Domain %1$s%2$s.', 'strona-dobra-kontrolki-bezpieczenstwa' ), '<strong>' . esc_html( $data['domain'] ) . '</strong>', esc_html( $org_part ) ) ) . ' ' . esc_html( $scan_text ) . '</p>';
		$extra = ( ! empty( $data['ignored'] ) ? /* translators: %d: number of reports; keep the leading space and dot */ sprintf( __( ' · marked as ignored in moje.cert.pl: %d', 'strona-dobra-kontrolki-bezpieczenstwa' ), (int) $data['ignored'] ) : '' ) . ( ! empty( $data['truncated'] ) ? /* translators: keep the leading space and dot */ __( ' · only part was fetched (there are very many)', 'strona-dobra-kontrolki-bezpieczenstwa' ) : '' );
		echo '<p>' . wp_kses_post( /* translators: %1$s, %2$s, %3$s: numbers in bold, %4$s: additional notes (may be empty) */ sprintf( __( 'Open reports: high %1$s · medium %2$s · low %3$s%4$s.', 'strona-dobra-kontrolki-bezpieczenstwa' ), '<strong>' . (int) $count['high'] . '</strong>', '<strong>' . (int) $count['medium'] . '</strong>', '<strong>' . (int) $count['low'] . '</strong>', esc_html( $extra ) ) ) . '</p>';
		if ( ! empty( $info['leak_count'] ) ) {
			$leaks = '<strong>' . (int) $info['leak_count'] . '</strong>' . ( '' !== (string) $info['leak_latest'] ? esc_html( /* translators: %s: date; keep the leading space */ sprintf( __( ' (the newest from %s)', 'strona-dobra-kontrolki-bezpieczenstwa' ), $info['leak_latest'] ) ) : '' );
		} else {
			$leaks = esc_html__( 'none', 'strona-dobra-kontrolki-bezpieczenstwa' );
		}
		echo '<p>' . wp_kses_post( /* translators: %s: number of leaks or "none" */ sprintf( __( 'Password leaks with addresses in this domain: %s.', 'strona-dobra-kontrolki-bezpieczenstwa' ), $leaks ) ) . '</p>';
		if ( 'end' !== self::cert_scan_time( $data )[1] && ! empty( $data['shape'] ) ) {
			echo '<p class="lampki-muted">' . esc_html( /* translators: %s: list of field names */ sprintf( __( 'Fields in the moje.cert.pl response (to check why the date is missing): %s', 'strona-dobra-kontrolki-bezpieczenstwa' ), $data['shape'] ) ) . '</p>';
		}
		if ( $low ) {
			echo '<details><summary>' . esc_html( /* translators: %d: number of reports */ sprintf( __( 'Low – for information only (%d)', 'strona-dobra-kontrolki-bezpieczenstwa' ), count( $low ) ) ) . '</summary><ul class="lampki-help">';
			foreach ( array_slice( $low, 0, 30 ) as $r ) {
				$what = '' !== $r['text'] ? self::clip( $r['text'], 200 ) : $r['type'];
				echo '<li>' . esc_html( $what . ( '' !== $r['target'] ? ' – ' . $r['target'] : '' ) ) . '</li>';
			}
			echo '</ul></details>';
		}
		echo '<p class="lampki-muted">' . wp_kses_post( /* translators: %s: link to moje.cert.pl */ sprintf( __( 'High reports turn on a red light, medium ones and leaks – a yellow one, low ones are only here. Fix description and recheck: %s.', 'strona-dobra-kontrolki-bezpieczenstwa' ), '<a href="https://moje.cert.pl/" target="_blank" rel="noopener noreferrer">moje.cert.pl</a>' ) ) . '</p>';
	}

	/* ---------------------------------------------------------------------
	 * Event descriptions
	 * ------------------------------------------------------------------- */

	private static function alert_defs() {
		static $defs = null;
		if ( null === $defs ) {
			$defs = array();
			if ( class_exists( '\WSAL\Controllers\Alert_Manager' ) && method_exists( '\WSAL\Controllers\Alert_Manager', 'get_alerts' ) ) {
				try {
					$defs = (array) \WSAL\Controllers\Alert_Manager::get_alerts();
				} catch ( \Throwable $e ) {
					$defs = array();
				}
			}
		}
		return $defs;
	}

	private static function plain( $text ) {
		// Line-breaking tags become a separator, so words do not stick together after removing HTML.
		$text = preg_replace( '#<br\s*/?>|</(p|div|li|tr|h[1-6])>#i', ' · ', (string) $text );
		$text = html_entity_decode( $text, ENT_QUOTES, 'UTF-8' );
		$text = wp_strip_all_tags( $text );
		$text = preg_replace( '/\s+/u', ' ', $text );
		$text = preg_replace( '/(\s*·\s*)+/u', ' · ', $text );
		return trim( $text, " ·\t\n\r\0\x0B" );
	}

	private static function alert_title( $code ) {
		$defs = self::alert_defs();
		if ( ! empty( $defs[ $code ]['desc'] ) ) {
			return /* translators: %1$s: event description, %2$s: event code */ sprintf( __( '%1$s (code %2$s)', 'strona-dobra-kontrolki-bezpieczenstwa' ), self::plain( $defs[ $code ]['desc'] ), $code );
		}
		return /* translators: %s: event code */ sprintf( __( 'Event with code %s', 'strona-dobra-kontrolki-bezpieczenstwa' ), $code );
	}

	private static function severity_label( $severity ) {
		$labels = array(
			500 => _x( 'critical', 'severity', 'strona-dobra-kontrolki-bezpieczenstwa' ),
			400 => _x( 'high', 'severity', 'strona-dobra-kontrolki-bezpieczenstwa' ),
			300 => _x( 'medium', 'severity', 'strona-dobra-kontrolki-bezpieczenstwa' ),
			250 => _x( 'low', 'severity', 'strona-dobra-kontrolki-bezpieczenstwa' ),
			200 => _x( 'informational', 'severity', 'strona-dobra-kontrolki-bezpieczenstwa' ),
		);
		$s      = (int) $severity;
		return ( isset( $labels[ $s ] ) ? $labels[ $s ] : _x( 'unknown', 'severity', 'strona-dobra-kontrolki-bezpieczenstwa' ) ) . ' (' . $s . ')';
	}

	private static function user_label( $row ) {
		$name = isset( $row['username'] ) ? (string) $row['username'] : '';
		if ( '' === $name && ! empty( $row['user_id'] ) ) {
			$user = get_userdata( (int) $row['user_id'] );
			$name = $user ? $user->user_login : 'ID ' . (int) $row['user_id'];
		}
		if ( '' === $name ) {
			return '';
		}
		if ( ! empty( $row['user_roles'] ) ) {
			$name .= ' (' . str_replace( ',', ', ', (string) $row['user_roles'] ) . ')';
		}
		return $name;
	}

	private static function fmt_time( $timestamp ) {
		return wp_date( 'Y-m-d H:i:s', (int) $timestamp );
	}

	/** Event description and metadata – through WP Activity Log, and if that fails, straight from the metadata table. */
	private static function event_details( array $row ) {
		$meta    = array();
		$message = '';
		if ( class_exists( '\WSAL\Entities\Occurrences_Entity' ) ) {
			try {
				$meta    = (array) \WSAL\Entities\Occurrences_Entity::get_meta_array( (int) $row['id'], $row );
				$message = \WSAL\Entities\Occurrences_Entity::get_alert_message(
					array(
						'id'          => (int) $row['id'],
						'alert_id'    => (int) $row['alert_id'],
						'meta_values' => $meta,
					)
				);
			} catch ( \Throwable $e ) {
				$meta    = array();
				$message = '';
			}
		}

		if ( empty( $meta ) ) {
			$db   = self::db();
			$t    = self::tables( $db );
			$rows = $db->get_results( $db->prepare( "SELECT name, value FROM `{$t['meta']}` WHERE occurrence_id = %d LIMIT 80", (int) $row['id'] ), ARRAY_A );
			foreach ( (array) $rows as $m ) {
				$value                = (string) $m['value'];
				$meta[ $m['name'] ] = is_serialized( $value ) ? @unserialize( $value, array( 'allowed_classes' => false ) ) : $value; // phpcs:ignore
			}
		}

		return array( self::plain( $message ), $meta );
	}

	/** Text to copy and paste into a conversation (or into an e-mail). */
	public static function copy_text( array $item ) {
		$lines   = array();
		$lines[] = sprintf( '[%s] %s', 'red' === $item['level'] ? __( 'RED LIGHT', 'strona-dobra-kontrolki-bezpieczenstwa' ) : __( 'YELLOW LIGHT', 'strona-dobra-kontrolki-bezpieczenstwa' ), $item['rule'] );
		$lines[] = /* translators: %s: source name */ sprintf( __( 'Source: %s', 'strona-dobra-kontrolki-bezpieczenstwa' ), self::source_name( $item ) );
		$lines[] = /* translators: %s: what happened */ sprintf( __( 'What: %s', 'strona-dobra-kontrolki-bezpieczenstwa' ), $item['title'] );
		$lines[] = empty( $item['found'] )
			? /* translators: %1$s: date and time, %2$s: time zone */ sprintf( __( 'When: %1$s (time zone: %2$s)', 'strona-dobra-kontrolki-bezpieczenstwa' ), self::fmt_time( $item['time'] ), wp_timezone_string() )
			: /* translators: %1$s: date and time, %2$s: time zone */ sprintf( __( 'Detected: %1$s (time zone: %2$s)', 'strona-dobra-kontrolki-bezpieczenstwa' ), self::fmt_time( $item['time'] ), wp_timezone_string() );
		if ( '' !== $item['ip'] ) {
			$lines[] = /* translators: %s: IP address */ sprintf( __( 'IP address: %s', 'strona-dobra-kontrolki-bezpieczenstwa' ), $item['ip'] );
		}
		if ( '' !== $item['user'] ) {
			$lines[] = /* translators: %s: user */ sprintf( __( 'User: %s', 'strona-dobra-kontrolki-bezpieczenstwa' ), $item['user'] );
		}

		if ( ! empty( $item['row'] ) ) {
			$row = $item['row'];
			list( $message, $meta ) = self::event_details( $row );
			$lines[] = /* translators: %d: log entry ID */ sprintf( __( 'WP Activity Log entry ID: %d', 'strona-dobra-kontrolki-bezpieczenstwa' ), (int) $row['id'] );
			$lines[] = /* translators: %d: event code */ sprintf( __( 'Event code: %d', 'strona-dobra-kontrolki-bezpieczenstwa' ), (int) $row['alert_id'] );
			$lines[] = /* translators: %s: severity */ sprintf( __( 'Severity: %s', 'strona-dobra-kontrolki-bezpieczenstwa' ), self::severity_label( $row['severity'] ) );
			$lines[] = /* translators: %1$s: object, %2$s: event type */ sprintf( __( 'Object / event type: %1$s / %2$s', 'strona-dobra-kontrolki-bezpieczenstwa' ), $row['object'], $row['event_type'] );
			if ( ! empty( $row['post_id'] ) ) {
				$lines[] = /* translators: %1$d: post ID, %2$s: post type, %3$s: post status */ sprintf( __( 'Post/page: ID %1$d (%2$s, %3$s)', 'strona-dobra-kontrolki-bezpieczenstwa' ), (int) $row['post_id'], $row['post_type'], $row['post_status'] );
			}
			if ( '' !== (string) $row['user_agent'] ) {
				$lines[] = /* translators: %s: browser user agent */ sprintf( __( 'Browser: %s', 'strona-dobra-kontrolki-bezpieczenstwa' ), $row['user_agent'] );
			}
			if ( '' !== $message ) {
				$lines[] = /* translators: %s: event description */ sprintf( __( 'Description: %s', 'strona-dobra-kontrolki-bezpieczenstwa' ), $message );
			}
			$detail_lines = array();
			foreach ( $meta as $name => $value ) {
				if ( in_array( $name, self::SKIP_META, true ) || '' === $value || null === $value || array() === $value ) {
					continue;
				}
				$value = is_scalar( $value ) ? (string) $value : (string) wp_json_encode( $value );
				// Fields that may hold a secret are not copied; in the others a password or key in the text is hidden.
				$value = preg_match( '/pass|secret|token|api_?key|auth|cookie|nonce|salt|session/i', (string) $name ) ? '***' : self::redact( $value );
				if ( function_exists( 'mb_strlen' ) && mb_strlen( $value ) > 300 ) {
					$value = mb_substr( $value, 0, 300 ) . '…';
				}
				$detail_lines[] = '  - ' . $name . ': ' . $value;
				if ( count( $detail_lines ) >= 40 ) {
					break;
				}
			}
			if ( $detail_lines ) {
				$lines[] = __( 'Details:', 'strona-dobra-kontrolki-bezpieczenstwa' );
				$lines   = array_merge( $lines, $detail_lines );
			}
		} else {
			foreach ( $item['extra'] as $extra ) {
				$lines[] = $extra;
			}
			if ( $item['ids'] ) {
				$lines[] = /* translators: %s: list of IDs */ sprintf( __( 'WP Activity Log entry IDs: %s', 'strona-dobra-kontrolki-bezpieczenstwa' ), implode( ', ', $item['ids'] ) . ( count( $item['ids'] ) >= 30 ? ', …' : '' ) );
			}
		}

		$lines[] = /* translators: %s: version number */ sprintf( __( 'WP Activity Log version: %s', 'strona-dobra-kontrolki-bezpieczenstwa' ), self::wsal_version() );
		return implode( "\n", $lines );
	}

	/* ---------------------------------------------------------------------
	 * Summary in plain words
	 *
	 * Lights arranged into matters ("New accounts", "Plugins and themes"…), each described
	 * in one sentence: what, who and from where, and what to do about it. The full list is below.
	 * ------------------------------------------------------------------- */

	/** Order of matters: from the ones that look most like a break-in. */
	const GROUP_ORDER = array( 'admins_hidden', 'attack', 'apppass', 'mufiles', 'dbobjects', 'options', 'cert', 'wordfence', 'fail', 'code', 'admins', 'roles', 'dbstruct', 'other_db', 'users_new', 'users_roles', 'users_other', 'plugins', 'files', 'settings', 'passwords', 'newip', 'other' );

	private static function group_titles() {
		return array(
			'admins_hidden' => __( 'Hidden administrator account', 'strona-dobra-kontrolki-bezpieczenstwa' ),
			'attack'        => __( 'Traces of a known attack', 'strona-dobra-kontrolki-bezpieczenstwa' ),
			'apppass'       => __( 'Application passwords', 'strona-dobra-kontrolki-bezpieczenstwa' ),
			'mufiles'       => __( 'Automatically loaded files', 'strona-dobra-kontrolki-bezpieczenstwa' ),
			'dbobjects'     => __( 'Triggers and jobs in the database', 'strona-dobra-kontrolki-bezpieczenstwa' ),
			'options'       => __( 'Important settings changed in the database', 'strona-dobra-kontrolki-bezpieczenstwa' ),
			'cert'          => 'CERT Polska',
			'wordfence'     => 'Wordfence',
			'fail'          => __( 'Failed logins', 'strona-dobra-kontrolki-bezpieczenstwa' ),
			'code'          => __( 'Code in content', 'strona-dobra-kontrolki-bezpieczenstwa' ),
			'admins'        => __( 'Administrator accounts', 'strona-dobra-kontrolki-bezpieczenstwa' ),
			'roles'         => __( 'Roles and account registration', 'strona-dobra-kontrolki-bezpieczenstwa' ),
			'dbstruct'      => __( 'Database structure and privileges', 'strona-dobra-kontrolki-bezpieczenstwa' ),
			'other_db'      => __( 'Other database check results', 'strona-dobra-kontrolki-bezpieczenstwa' ),
			'users_new'     => __( 'New accounts', 'strona-dobra-kontrolki-bezpieczenstwa' ),
			'users_roles'   => __( 'Role changes', 'strona-dobra-kontrolki-bezpieczenstwa' ),
			'users_other'   => __( 'Other account changes', 'strona-dobra-kontrolki-bezpieczenstwa' ),
			'plugins'       => __( 'Plugins and themes', 'strona-dobra-kontrolki-bezpieczenstwa' ),
			'files'         => __( 'File editing in the dashboard', 'strona-dobra-kontrolki-bezpieczenstwa' ),
			'settings'      => __( 'Site settings', 'strona-dobra-kontrolki-bezpieczenstwa' ),
			'passwords'     => __( 'Passwords', 'strona-dobra-kontrolki-bezpieczenstwa' ),
			'newip'         => __( 'Logins from new addresses', 'strona-dobra-kontrolki-bezpieczenstwa' ),
			'other'         => __( 'Other important events', 'strona-dobra-kontrolki-bezpieczenstwa' ),
		);
	}

	/** Which matter a light belongs to. */
	public static function group_of( array $item ) {
		$check = isset( $item['check'] ) ? (string) $item['check'] : '';
		if ( '' !== $check ) {
			$map = array(
				'hidden_admin'  => 'admins_hidden',
				'direct_cap'    => 'admins_hidden',
				'admin'         => 'admins',
				'role'          => 'roles',
				'defrole_admin' => 'roles',
				'register_on'   => 'roles',
				'opt'           => 'options',
				'post'          => 'code',
				'comment'       => 'code',
				'option'        => 'code',
				'trigger'       => 'dbobjects',
				'db_event'      => 'dbobjects',
				'routine'       => 'dbobjects',
				'tables'        => 'dbstruct',
				'grants'        => 'dbstruct',
				'wf_login'      => 'wordfence',
				'wfissue'       => 'wordfence',
				'apppass'       => 'apppass',
				'apppass_admin' => 'apppass',
				'userpat'       => 'attack',
				'mu'            => 'mufiles',
				'cert'          => 'cert',
				'cert_leak'     => 'cert',
			);
			return isset( $map[ $check ] ) ? $map[ $check ] : 'other_db';
		}
		$key = (string) $item['key'];
		if ( 0 === strpos( $key, 'fail|' ) || 0 === strpos( $key, 'failw|' ) ) {
			return 'fail';
		}
		if ( 0 === strpos( $key, 'newip|' ) ) {
			return 'newip';
		}
		$code = ! empty( $item['row'] ) ? (int) $item['row']['alert_id'] : 0;
		if ( in_array( $code, array( 4000, 4001, 4012 ), true ) ) {
			return 'users_new';
		}
		if ( 4002 === $code ) {
			return 'users_roles';
		}
		if ( in_array( $code, array( 4003, 4004, 4029 ), true ) ) {
			return 'passwords';
		}
		if ( $code >= 4000 && $code < 5000 ) {
			return 'users_other';
		}
		if ( $code >= 5000 && $code < 6000 ) {
			return 'plugins';
		}
		if ( in_array( $code, array( 2046, 2051 ), true ) ) {
			return 'files';
		}
		if ( $code >= 6000 && $code < 7000 ) {
			return 'settings';
		}
		return 'other';
	}

	/**
	 * Summary: one sentence for the top and a list of matters.
	 *
	 * @return array{headline: array, groups: array, red: int, yellow: int, text: string}
	 */
	public static function summary( $data = null ) {
		static $memo = null;
		if ( null === $data ) {
			if ( null !== $memo ) {
				return $memo;
			}
			$data = self::analyze();
		}

		$ids = array();
		foreach ( $data['items'] as $item ) {
			if ( ! empty( $item['row'] ) ) {
				$ids[] = (int) $item['row']['id'];
			}
		}
		$meta  = self::summary_meta( array_slice( $ids, 0, 400 ) );
		$usual = isset( $data['usual_ips'] ) ? (array) $data['usual_ips'] : array();

		$by_group = array();
		foreach ( $data['items'] as $item ) {
			$by_group[ self::group_of( $item ) ][] = $item;
		}

		$groups = array();
		foreach ( self::GROUP_ORDER as $gid ) {
			if ( ! empty( $by_group[ $gid ] ) ) {
				$groups[] = self::describe_group( $gid, $by_group[ $gid ], $meta, $usual );
			}
		}
		usort(
			$groups,
			function ( $a, $b ) {
				if ( $a['level'] !== $b['level'] ) {
					return 'red' === $a['level'] ? -1 : 1;
				}
				return array_search( $a['id'], self::GROUP_ORDER, true ) <=> array_search( $b['id'], self::GROUP_ORDER, true );
			}
		);

		list( $red, $yellow ) = self::counts( $data['items'] );
		$serious              = array();
		$own_red              = array();
		$all_titles           = array();
		foreach ( $groups as $g ) {
			$quoted       = /* translators: a name in quotation marks */ sprintf( __( '“%s”', 'strona-dobra-kontrolki-bezpieczenstwa' ), $g['title'] );
			$all_titles[] = $quoted;
			if ( 'red' === $g['level'] ) {
				if ( $g['own'] ) {
					$own_red[] = $quoted;
				} else {
					$serious[] = $quoted;
				}
			}
		}

		// Problems with the lights themselves: a failed or outdated check means that "nothing" may not be true.
		$health_red    = false;
		$health_yellow = false;
		foreach ( (array) $data['health'] as $p ) {
			$health_red    = $health_red || 'red' === $p[0];
			$health_yellow = $health_yellow || 'yellow' === $p[0];
		}

		if ( $serious ) {
			$headline = array( 'red', /* translators: %s: list of matters */ sprintf( __( 'Attention – check first: %s.', 'strona-dobra-kontrolki-bezpieczenstwa' ), self::join_list( $serious, 3 ) ) . ' ' . ( $own_red ? __( 'The other red ones come from an account and address that logged in here before – check whether you recognize them.', 'strona-dobra-kontrolki-bezpieczenstwa' ) : __( 'Details below, in red.', 'strona-dobra-kontrolki-bezpieczenstwa' ) ) );
		} elseif ( $own_red ) {
			// The address alone does not prove who it was (the same network, a taken-over session) – the light stays red.
			$headline = array( 'red', /* translators: %s: list of matters */ sprintf( __( 'Red lights: %s. They come from an account and address that logged in here before – check whether you recognize these changes. If you do, confirm them.', 'strona-dobra-kontrolki-bezpieczenstwa' ), self::join_list( $own_red, 3 ) ) );
		} elseif ( $health_red ) {
			$headline = array( 'red', __( 'The lights may be incomplete – part of the check did not work. What happened is described at the top of the page.', 'strona-dobra-kontrolki-bezpieczenstwa' ) );
		} elseif ( $groups ) {
			$headline = array( 'yellow', /* translators: %s: list of matters */ sprintf( __( 'Nothing urgent. To look through when you have a moment: %s.', 'strona-dobra-kontrolki-bezpieczenstwa' ), self::join_list( $all_titles, 4 ) ) );
		} elseif ( $health_yellow ) {
			$headline = array( 'yellow', /* translators: %d: number of days */ sprintf( _n( 'No open lights from the last %d day, but there are notes about the check itself – see the top of the page.', 'No open lights from the last %d days, but there are notes about the check itself – see the top of the page.', $data['days'], 'strona-dobra-kontrolki-bezpieczenstwa' ), $data['days'] ) );
		} else {
			$headline = array( 'green', /* translators: %d: number of days */ sprintf( _n( 'All calm – no open lights in the checked range (last %d day).', 'All calm – no open lights in the checked range (last %d days).', $data['days'], 'strona-dobra-kontrolki-bezpieczenstwa' ), $data['days'] ) );
		}

		$lines   = array();
		$lines[] = /* translators: %1$d: number of days, %2$s: date and time */ sprintf( _n( 'SUMMARY OF LIGHTS (last %1$d day, as of %2$s)', 'SUMMARY OF LIGHTS (last %1$d days, as of %2$s)', $data['days'], 'strona-dobra-kontrolki-bezpieczenstwa' ), $data['days'], self::fmt_time( $data['generated'] ) );
		$lines[] = $headline[1];
		if ( $red || $yellow ) {
			$lines[] = /* translators: %1$d: number of red lights, %2$d: number of yellow lights */ sprintf( __( 'Total: %1$d red and %2$d yellow lights.', 'strona-dobra-kontrolki-bezpieczenstwa' ), $red, $yellow );
		}
		foreach ( $groups as $g ) {
			$lines[] = '';
			$lines[] = sprintf( '[%s] %s (%d): %s', 'red' === $g['level'] ? /* translators: light color in a plain-text summary */ __( 'RED', 'strona-dobra-kontrolki-bezpieczenstwa' ) : /* translators: light color in a plain-text summary */ __( 'YELLOW', 'strona-dobra-kontrolki-bezpieczenstwa' ), $g['title'], $g['count'], $g['text'] );
			if ( '' !== $g['who'] ) {
				$lines[] = '  ' . $g['who'];
			}
		}

		$result = array(
			'headline' => $headline,
			'groups'   => $groups,
			'red'      => $red,
			'yellow'   => $yellow,
			'text'     => implode( "\n", $lines ),
		);
		if ( func_num_args() === 0 ) {
			$memo = $result;
		}
		return $result;
	}

	/** A few fields from the WP Activity Log metadata (names of accounts, plugins, roles) – in one query. */
	private static function summary_meta( array $ids ) {
		$ids = array_values( array_unique( array_filter( array_map( 'intval', $ids ) ) ) );
		if ( ! $ids ) {
			return array();
		}
		$db    = self::db();
		$t     = self::tables( $db );
		$names = array( 'NewUserData', 'TargetUsername', 'TargetUserData', 'PluginData', 'PluginFile', 'Theme', 'NewTheme', 'NewRole' );
		$rows  = $db->get_results( "SELECT occurrence_id, name, value FROM `{$t['meta']}` WHERE occurrence_id IN (" . implode( ',', $ids ) . ") AND name IN ('" . implode( "','", $names ) . "')", ARRAY_A ); // phpcs:ignore WordPress.DB -- numbers and constant names
		$out   = array();
		foreach ( (array) $rows as $r ) {
			$value = (string) $r['value'];
			if ( is_serialized( $value ) ) {
				$value = self::raw_unserialize( $value );
			} elseif ( '' !== $value && ( '{' === $value[0] || '[' === $value[0] ) ) {
				$json  = json_decode( $value, true );
				$value = is_array( $json ) ? $json : $value;
			}
			if ( is_object( $value ) ) {
				$value = (array) $value;
			}
			$out[ (int) $r['occurrence_id'] ][ $r['name'] ] = $value;
		}
		return $out;
	}

	/** The first non-empty name from the given metadata fields. */
	private static function meta_name( array $m, array $fields ) {
		foreach ( $fields as $field ) {
			if ( ! isset( $m[ $field ] ) ) {
				continue;
			}
			$v = $m[ $field ];
			if ( is_array( $v ) ) {
				foreach ( array( 'Username', 'Name', 'user_login', 'Title' ) as $k ) {
					if ( isset( $v[ $k ] ) && is_scalar( $v[ $k ] ) && '' !== (string) $v[ $k ] ) {
						return (string) $v[ $k ];
					}
				}
			} elseif ( is_scalar( $v ) && '' !== (string) $v ) {
				return 'PluginFile' === $field ? basename( dirname( (string) $v ) ) : (string) $v;
			}
		}
		return '';
	}

	/** "a, b, c and 2 others". */
	private static function join_list( array $names, $max = 4 ) {
		$names = array_values( array_unique( array_filter( array_map( 'strval', $names ), 'strlen' ) ) );
		if ( count( $names ) <= $max ) {
			if ( count( $names ) < 2 ) {
				return implode( '', $names );
			}
			$last = array_pop( $names );
			return /* translators: %1$s: comma-separated list, %2$s: the last item */ sprintf( __( '%1$s and %2$s', 'strona-dobra-kontrolki-bezpieczenstwa' ), implode( ', ', $names ), $last );
		}
		$rest = count( $names ) - $max;
		return /* translators: %1$s: comma-separated list, %2$d: number of the remaining items */ sprintf( _n( '%1$s and %2$d other', '%1$s and %2$d others', $rest, 'strona-dobra-kontrolki-bezpieczenstwa' ), implode( ', ', array_slice( $names, 0, $max ) ), $rest );
	}

	/** "john.smith (2×), anna.brown". */
	private static function tally( array $names, $max = 5 ) {
		$count = array();
		foreach ( $names as $name ) {
			$name           = '' !== (string) $name ? (string) $name : '?';
			$count[ $name ] = ( isset( $count[ $name ] ) ? $count[ $name ] : 0 ) + 1;
		}
		arsort( $count );
		$parts = array();
		foreach ( $count as $name => $n ) {
			$parts[] = $name . ( $n > 1 ? ' (' . $n . '×)' : '' );
		}
		return self::join_list( $parts, $max );
	}

	/** Who and from where – and whether it all comes from one administrator account and the address it usually logs in from. */
	private static function who( array $list, array $usual ) {
		$me    = get_current_user_id();
		$own   = true;
		$pairs = array();
		foreach ( $list as $item ) {
			if ( empty( $item['row'] ) ) {
				return array( '', false );
			}
			$r       = $item['row'];
			$uid     = (int) $r['user_id'];
			$ip      = (string) $r['client_ip'];
			$name    = ( '' !== (string) $r['username'] && 'Unknown User' !== (string) $r['username'] ) ? (string) $r['username'] : __( 'someone not logged in', 'strona-dobra-kontrolki-bezpieczenstwa' );
			$pairs[] = /* translators: %1$s: user name, %2$s: IP address */ sprintf( __( '%1$s from %2$s', 'strona-dobra-kontrolki-bezpieczenstwa' ), $name, '' !== $ip ? $ip : /* translators: used in: someone from an unknown address */ __( 'an unknown address', 'strona-dobra-kontrolki-bezpieczenstwa' ) );
			$mine = $me ? $uid === $me : user_can( $uid, self::CAP ); // Without a logged-in person (e-mail from cron): an administrator account.
			if ( ! $mine || empty( $usual[ $uid ] ) || $usual[ $uid ] !== $ip || (int) $list[0]['row']['user_id'] !== $uid ) {
				$own = false;
			}
		}
		if ( $own ) {
			$r = $list[0]['row'];
			return array(
				(int) $r['user_id'] === $me
					? /* translators: %1$s: user name, %2$s: IP address */ sprintf( __( 'Everything from your account (%1$s) and from the address %2$s, which this account has logged in from many times. That does not prove it was you – check whether you recognize these changes.', 'strona-dobra-kontrolki-bezpieczenstwa' ), $r['username'], $r['client_ip'] )
					: /* translators: %1$s: user name, %2$s: IP address */ sprintf( __( 'Everything from the account %1$s and from the address %2$s, which this account has logged in from many times. That does not prove who it was – check whether you recognize these changes.', 'strona-dobra-kontrolki-bezpieczenstwa' ), $r['username'], $r['client_ip'] ),
				true,
			);
		}
		return array( /* translators: %s: list of users and addresses */ sprintf( __( 'Who and from where: %s.', 'strona-dobra-kontrolki-bezpieczenstwa' ), self::tally( $pairs, 4 ) ), false );
	}

	/**
	 * Light titles without repeating the matter's heading ("Hidden administrator account: …", "… – changed in the database").
	 * $formats are the translated sprintf() formats of those titles; the first %s is what remains.
	 */
	private static function titles( array $list, $max = 3, array $formats = array() ) {
		$titles = array();
		foreach ( $list as $item ) {
			$title = (string) $item['title'];
			foreach ( $formats as $format ) {
				$values = self::unformat( $format, $title );
				if ( $values ) {
					$title = trim( $values[0] );
					break;
				}
			}
			$titles[] = $title;
		}
		return self::join_list( $titles, $max );
	}

	/**
	 * The reverse of sprintf() for a (translated) format: the values of its %s and %d placeholders
	 * in their numbered order, or null when the text was not made from this format.
	 */
	private static function unformat( $format, $text ) {
		$format = str_replace( '%%', "\0", (string) $format );
		if ( ! preg_match_all( '/%(?:(\d+)\$)?([sd])/', $format, $found, PREG_SET_ORDER | PREG_OFFSET_CAPTURE ) ) {
			return null;
		}
		$regex = '';
		$order = array();
		$pos   = 0;
		foreach ( $found as $i => $f ) {
			$regex  .= preg_quote( str_replace( "\0", '%', substr( $format, $pos, $f[0][1] - $pos ) ), '/' );
			$regex  .= 'd' === $f[2][0] ? '(\d+)' : '(.+?)';
			$order[] = ( isset( $f[1][0] ) && '' !== $f[1][0] ) ? (int) $f[1][0] : $i + 1;
			$pos     = $f[0][1] + strlen( $f[0][0] );
		}
		$regex .= preg_quote( str_replace( "\0", '%', substr( $format, $pos ) ), '/' );
		if ( ! preg_match( '/^' . $regex . '$/su', (string) $text, $m ) ) {
			return null;
		}
		$values = array();
		foreach ( $order as $i => $n ) {
			$values[ $n ] = $m[ $i + 1 ];
		}
		ksort( $values );
		return array_values( $values );
	}

	/** One matter: title, sentence, who, advice and light keys (for "Mark as reviewed" for the whole matter). */
	private static function describe_group( $gid, array $list, array $meta, array $usual ) {
		$red = 0;
		foreach ( $list as $item ) {
			$red += 'red' === $item['level'] ? 1 : 0;
		}
		$level  = $red ? 'red' : 'yellow';
		$count  = count( $list );
		$who    = '';
		$own    = false;
		$advice = '';
		$m      = function ( $item ) use ( $meta ) {
			return ( ! empty( $item['row'] ) && isset( $meta[ (int) $item['row']['id'] ] ) ) ? $meta[ (int) $item['row']['id'] ] : array();
		};

		switch ( $gid ) {
			case 'admins_hidden':
				$text   = /* translators: %s: list of accounts */ sprintf( __( 'An account with administrator rights that is not visible on the regular list of users: %s.', 'strona-dobra-kontrolki-bezpieczenstwa' ), self::titles( $list, 3, array( /* translators: %s: login and e-mail */ __( 'Hidden administrator account: %s', 'strona-dobra-kontrolki-bezpieczenstwa' ), /* translators: %s: login and e-mail */ __( 'Account with administrator capabilities but no role: %s', 'strona-dobra-kontrolki-bezpieczenstwa' ) ) ) );
				$advice = __( 'This is serious – this is how accounts are hidden after a break-in. Copy the details and pass them to a WordPress specialist or your hosting company.', 'strona-dobra-kontrolki-bezpieczenstwa' );
				break;
			case 'attack':
				$text   = /* translators: %s: list of findings */ sprintf( __( 'Traces similar to the December 2026 attack on customers of a Polish hosting company: %s.', 'strona-dobra-kontrolki-bezpieczenstwa' ), self::titles( $list, 4 ) );
				$advice = $red ? __( 'Check Users and application passwords right away. Copy the details and pass them to a WordPress specialist or your hosting company.', 'strona-dobra-kontrolki-bezpieczenstwa' ) : __( 'If it is a real user, mark it as reviewed.', 'strona-dobra-kontrolki-bezpieczenstwa' );
				break;
			case 'apppass':
				$new_ones = array();
				$known    = array();
				$on_admin = array();
				foreach ( $list as $item ) {
					if ( 'apppass_admin' === $item['check'] ) {
						$v          = self::unformat( /* translators: %1$s: password name, %2$s: user login */ __( 'Application password “%1$s” on administrator account %2$s', 'strona-dobra-kontrolki-bezpieczenstwa' ), (string) $item['title'] );
						$on_admin[] = $v ? /* translators: %1$s: application password name, %2$s: user login */ sprintf( __( '“%1$s” (%2$s)', 'strona-dobra-kontrolki-bezpieczenstwa' ), $v[0], $v[1] ) : (string) $item['title'];
						continue;
					}
					$v    = self::unformat( /* translators: %1$s: password name, %2$s: user login */ __( 'Application password “%1$s” of account %2$s', 'strona-dobra-kontrolki-bezpieczenstwa' ), (string) $item['title'] );
					$name = $v ? /* translators: %1$s: application password name, %2$s: user login */ sprintf( __( '“%1$s” of account %2$s', 'strona-dobra-kontrolki-bezpieczenstwa' ), $v[0], $v[1] ) : (string) $item['title'];
					if ( 'red' === $item['level'] ) {
						$new_ones[] = $name;
					} else {
						$known[] = $name;
					}
				}
				$parts = array();
				if ( $new_ones ) {
					$parts[] = /* translators: %s: list of passwords */ sprintf( __( 'New or suspicious application passwords: %s.', 'strona-dobra-kontrolki-bezpieczenstwa' ), self::join_list( $new_ones, 4 ) );
				}
				if ( $known ) {
					$parts[] = /* translators: %s: list of items */ sprintf( __( 'To confirm once: %s.', 'strona-dobra-kontrolki-bezpieczenstwa' ), self::join_list( $known, 4 ) );
				}
				if ( $on_admin ) {
					$parts[] = /* translators: %s: list of passwords */ sprintf( __( 'On an administrator account: %s – better move such passwords to a separate account with the Editor role (instructions in the details).', 'strona-dobra-kontrolki-bezpieczenstwa' ), self::join_list( $on_admin, 3 ) );
				}
				$text   = implode( ' ', $parts );
				$advice = $red ? __( 'If it is not your application\'s password, remove it in the account profile – changing the password alone does not turn it off.', 'strona-dobra-kontrolki-bezpieczenstwa' ) : __( 'If you know these passwords (e.g. of an app on a computer or phone), click “Mark as reviewed”.', 'strona-dobra-kontrolki-bezpieczenstwa' );
				break;
			case 'mufiles':
				$hot  = array();
				$calm = array();
				foreach ( $list as $item ) {
					$v    = self::unformat( /* translators: %s: file path */ __( 'File wp-content/%s', 'strona-dobra-kontrolki-bezpieczenstwa' ), (string) $item['title'] );
					$name = $v ? 'wp-content/' . $v[0] : (string) $item['title'];
					if ( 'red' === $item['level'] ) {
						$hot[] = $name;
					} else {
						$calm[] = $name;
					}
				}
				$parts = array();
				if ( $hot ) {
					$parts[] = /* translators: %s: list of files */ sprintf( __( 'New or changed files that WordPress runs by itself: %s.', 'strona-dobra-kontrolki-bezpieczenstwa' ), self::join_list( $hot, 4 ) );
				}
				if ( $calm ) {
					$parts[] = $hot ? /* translators: %s: list of items */ sprintf( __( 'To confirm once: %s.', 'strona-dobra-kontrolki-bezpieczenstwa' ), self::join_list( $calm, 4 ) ) : /* translators: %s: list of files */ sprintf( __( 'Automatically run files, to confirm once: %s.', 'strona-dobra-kontrolki-bezpieczenstwa' ), self::join_list( $calm, 4 ) );
				}
				$text   = implode( ' ', $parts );
				$advice = $red ? __( 'If you did not install anything, do not delete the file right away – copy the details and pass them to a WordPress specialist or your hosting company.', 'strona-dobra-kontrolki-bezpieczenstwa' ) : __( 'Such files are often added by the hosting company or a caching plugin. If you know them, click “Mark as reviewed”.', 'strona-dobra-kontrolki-bezpieczenstwa' );
				break;
			case 'dbobjects':
				$text   = /* translators: %s: list of database objects */ sprintf( __( 'The database has triggers, jobs or routines that WordPress does not use: %s.', 'strona-dobra-kontrolki-bezpieczenstwa' ), self::titles( $list ) );
				$advice = __( 'This is a typical trace of a break-in (this is how the “bloguser” account used to be created). Copy the details and pass them to a WordPress specialist or your hosting company.', 'strona-dobra-kontrolki-bezpieczenstwa' );
				break;
			case 'options':
				$text   = /* translators: %s: list of settings */ sprintf( __( 'These settings changed in the database, and the logs have no trace of who did it: %s.', 'strona-dobra-kontrolki-bezpieczenstwa' ), self::titles( $list, 4, array( /* translators: %s: name of the setting */ __( '%s – changed in the database', 'strona-dobra-kontrolki-bezpieczenstwa' ) ) ) );
				$advice = __( 'If you did not change them yourself, check them in Settings.', 'strona-dobra-kontrolki-bezpieczenstwa' );
				break;
			case 'cert':
				$text   = /* translators: %s: list of reports */ sprintf( __( 'Results from moje.cert.pl: %s.', 'strona-dobra-kontrolki-bezpieczenstwa' ), self::titles( $list, 3 ) );
				$advice = $red
					? __( 'CERT found a serious problem from the outside. The description and the way to fix it are in moje.cert.pl – pass them to a WordPress specialist or your hosting company. The light will go off when CERT stops reporting it.', 'strona-dobra-kontrolki-bezpieczenstwa' )
					: __( 'The description and the way to fix it are in moje.cert.pl. The light will go off when CERT stops reporting it, or mark it as reviewed.', 'strona-dobra-kontrolki-bezpieczenstwa' );
				break;
			case 'wordfence':
				$text   = self::titles( $list ) . '.';
				$advice = __( 'The details are in Wordfence.', 'strona-dobra-kontrolki-bezpieczenstwa' );
				break;
			case 'fail':
				$ips = array();
				foreach ( $list as $item ) {
					$ips[] = $item['ip'];
				}
				if ( $red ) {
					$parts = array();
					foreach ( $list as $item ) {
						if ( 'red' !== $item['level'] ) {
							continue;
						}
						$parts[] = isset( $item['fails'] )
							? /* translators: %1$s: IP address, %2$d: number of failed attempts, %3$s: user */ sprintf( _n( '%1$s (%2$d mistake, then a successful login as %3$s)', '%1$s (%2$d mistakes, then a successful login as %3$s)', (int) $item['fails'], 'strona-dobra-kontrolki-bezpieczenstwa' ), $item['ip'], (int) $item['fails'], $item['user'] )
							: $item['title'];
					}
					$text   = /* translators: %s: list of addresses */ sprintf( __( 'Someone logged in from an address that had failed attempts before: %s.', 'strona-dobra-kontrolki-bezpieczenstwa' ), self::join_list( $parts, 3 ) );
					if ( $count > $red ) {
						$text .= ' ' . /* translators: %d: number of IP addresses */ sprintf( _n( 'On top of that, %d address guessed passwords without success.', 'On top of that, %d addresses guessed passwords without success.', $count - $red, 'strona-dobra-kontrolki-bezpieczenstwa' ), $count - $red );
					}
					$advice = __( 'If it was not you (e.g. a few mistakes in the password), change this account\'s password right away.', 'strona-dobra-kontrolki-bezpieczenstwa' );
				} else {
					$text   = /* translators: %1$d: number of IP addresses, %2$s: list of addresses */ sprintf( _n( 'Someone tried to guess passwords to existing accounts from %1$d address: %2$s. Nobody succeeded.', 'Someone tried to guess passwords to existing accounts from %1$d addresses: %2$s. Nobody succeeded.', $count, 'strona-dobra-kontrolki-bezpieczenstwa' ), $count, self::join_list( $ips, 3 ) );
					$advice = __( 'Wordfence usually blocks such addresses by itself. A strong password and two-step login are enough.', 'strona-dobra-kontrolki-bezpieczenstwa' );
				}
				break;
			case 'code':
				$kinds = array( 'post' => 0, 'comment' => 0, 'option' => 0 );
				foreach ( $list as $item ) {
					if ( isset( $kinds[ $item['check'] ] ) ) {
						++$kinds[ $item['check'] ];
					}
				}
				$parts = array();
				if ( $kinds['post'] ) {
					$parts[] = /* translators: %d: number of posts and pages */ sprintf( _n( '%d post or page', '%d posts or pages', $kinds['post'], 'strona-dobra-kontrolki-bezpieczenstwa' ), $kinds['post'] );
				}
				if ( $kinds['comment'] ) {
					$parts[] = /* translators: %d: number of comments */ sprintf( _n( '%d comment', '%d comments', $kinds['comment'], 'strona-dobra-kontrolki-bezpieczenstwa' ), $kinds['comment'] );
				}
				if ( $kinds['option'] ) {
					$parts[] = /* translators: %d: number of options */ sprintf( _n( '%d option in the database', '%d options in the database', $kinds['option'], 'strona-dobra-kontrolki-bezpieczenstwa' ), $kinds['option'] );
				}
				$text = /* translators: %s: list such as “2 posts or pages, 1 comment” */ sprintf( __( 'Code found in content: %s.', 'strona-dobra-kontrolki-bezpieczenstwa' ), implode( ', ', $parts ) );
				if ( $red ) {
					$text  .= ' ' . /* translators: %d: number of items */ sprintf( _n( 'Of these, %d looks dangerous (e.g. eval, base64).', 'Of these, %d look dangerous (e.g. eval, base64).', $red, 'strona-dobra-kontrolki-bezpieczenstwa' ), $red );
					$advice = __( 'Dangerous-looking code is a common trace of a break-in – copy these items and pass them to a WordPress specialist or your hosting company.', 'strona-dobra-kontrolki-bezpieczenstwa' );
				} else {
					$advice = __( 'Usually these are embeds from other sites (forms, widgets, frames). If you know them, mark them as reviewed.', 'strona-dobra-kontrolki-bezpieczenstwa' );
				}
				break;
			case 'admins':
				$names  = self::titles( $list, 4, array( /* translators: %s: login and e-mail */ __( 'New administrator account: %s', 'strona-dobra-kontrolki-bezpieczenstwa' ), /* translators: %s: login and e-mail */ __( 'Changed administrator account: %s', 'strona-dobra-kontrolki-bezpieczenstwa' ), /* translators: %s: login and e-mail */ __( 'Administrator account: %s', 'strona-dobra-kontrolki-bezpieczenstwa' ) ) );
				$text   = $red ? /* translators: %s: list of accounts */ sprintf( __( 'New or changed administrator accounts: %s.', 'strona-dobra-kontrolki-bezpieczenstwa' ), $names ) : /* translators: %s: list of accounts */ sprintf( __( 'Administrator accounts to confirm once: %s.', 'strona-dobra-kontrolki-bezpieczenstwa' ), $names );
				$advice = $red ? __( 'If you did not create or change this account, this is serious – copy the details and pass them to a WordPress specialist or your hosting company.', 'strona-dobra-kontrolki-bezpieczenstwa' ) : __( 'If you know these accounts, click “Mark as reviewed” – they will light up again only when something changes in them.', 'strona-dobra-kontrolki-bezpieczenstwa' );
				break;
			case 'users_new':
				$names = array();
				foreach ( $list as $item ) {
					$names[] = self::meta_name( $m( $item ), array( 'NewUserData', 'TargetUsername', 'TargetUserData' ) );
				}
				$text = /* translators: %1$d: number of accounts, %2$s: list of names */ sprintf( _n( 'Created %1$d account: %2$s.', 'Created %1$d accounts: %2$s.', $count, 'strona-dobra-kontrolki-bezpieczenstwa' ), $count, self::tally( $names ) );
				break;
			case 'users_roles':
				$parts = array();
				foreach ( $list as $item ) {
					$mm      = $m( $item );
					$name    = self::meta_name( $mm, array( 'TargetUsername', 'TargetUserData' ) );
					$role    = self::meta_name( $mm, array( 'NewRole' ) );
					$parts[] = ( '' !== $name ? $name : '?' ) . ( '' !== $role ? ' → ' . $role : '' );
				}
				$text = /* translators: %s: list such as “john → editor” */ sprintf( __( 'Roles changed: %s.', 'strona-dobra-kontrolki-bezpieczenstwa' ), self::join_list( $parts, 4 ) );
				break;
			case 'passwords':
				$names = array();
				foreach ( $list as $item ) {
					$code    = (int) $item['row']['alert_id'];
					$names[] = 4003 === $code ? (string) $item['row']['username'] : self::meta_name( $m( $item ), array( 'TargetUsername', 'TargetUserData' ) );
				}
				$text = /* translators: %s: list of accounts */ sprintf( __( 'Password changes and resets: %s.', 'strona-dobra-kontrolki-bezpieczenstwa' ), self::tally( $names ) );
				break;
			case 'plugins':
				$install    = _x( 'installation', 'plugin or theme action', 'strona-dobra-kontrolki-bezpieczenstwa' );
				$activation = _x( 'activation', 'plugin or theme action', 'strona-dobra-kontrolki-bezpieczenstwa' );
				$removal    = _x( 'removal', 'plugin or theme action', 'strona-dobra-kontrolki-bezpieczenstwa' );
				$update     = _x( 'update', 'plugin or theme action', 'strona-dobra-kontrolki-bezpieczenstwa' );
				$verbs      = array( 5000 => $install, 5001 => $activation, 5002 => _x( 'deactivation', 'plugin or theme action', 'strona-dobra-kontrolki-bezpieczenstwa' ), 5003 => $removal, 5004 => $update, 5005 => $install, 5006 => $activation, 5007 => $removal, 5031 => $update );
				$per   = array();
				foreach ( $list as $item ) {
					$code = (int) $item['row']['alert_id'];
					$name = self::meta_name( $m( $item ), array( 'PluginData', 'Theme', 'NewTheme', 'PluginFile' ) );
					$name = '' !== $name ? $name : self::alert_title( $code );
					$verb = isset( $verbs[ $code ] ) ? $verbs[ $code ] : _x( 'change', 'plugin or theme action', 'strona-dobra-kontrolki-bezpieczenstwa' );
					$per[ $name ][ $verb ] = ( isset( $per[ $name ][ $verb ] ) ? $per[ $name ][ $verb ] : 0 ) + 1;
				}
				$parts = array();
				foreach ( $per as $name => $verbs_done ) {
					$v = array();
					foreach ( $verbs_done as $verb => $n ) {
						$v[] = $verb . ( $n > 1 ? ' ×' . $n : '' );
					}
					$parts[] = $name . ' (' . implode( ', ', $v ) . ')';
				}
				$text = /* translators: %s: list such as “Akismet (update, activation)” */ sprintf( __( 'Changes to plugins and themes: %s.', 'strona-dobra-kontrolki-bezpieczenstwa' ), self::join_list( $parts, 4 ) );
				break;
			case 'newip':
				$parts = array();
				$users = array();
				$same  = true;
				$nets  = array();
				foreach ( $list as $item ) {
					$users[] = $item['user'];
					$hint    = array();
					if ( ! empty( $item['when'] ) ) {
						$hint[] = $item['when'];
					}
					if ( ! empty( $item['browser'] ) ) {
						$hint[] = ! empty( $item['same_ua'] ) ? /* translators: %s: browser and system */ sprintf( __( '%s, as usual', 'strona-dobra-kontrolki-bezpieczenstwa' ), $item['browser'] ) : $item['browser'];
					}
					$same    = $same && ! empty( $item['same_ua'] );
					$parts[] = $item['ip'] . ( $hint ? ' (' . implode( ', ', $hint ) . ')' : '' );
					if ( preg_match( '/^(\d+\.\d+)\./', (string) $item['ip'], $mm ) ) {
						$nets[ $mm[1] ] = true;
					}
				}
				$text = /* translators: %1$s: user names, %2$s: list of addresses */ sprintf( __( 'The account %1$s logged in from addresses that had not appeared before: %2$s.', 'strona-dobra-kontrolki-bezpieczenstwa' ), self::join_list( $users, 2 ), self::join_list( $parts, 4 ) );
				if ( $count > 1 && 1 === count( $nets ) ) {
					$text .= ' ' . /* translators: %s: the first two parts of an IP address, e.g. 83.21 */ sprintf( __( 'All of them are from the same network (%s.x.x), so probably from one place.', 'strona-dobra-kontrolki-bezpieczenstwa' ), key( $nets ) );
				}
				$advice = $same
					? __( 'You do not need to remember the address: recall where you were at the time. The browser and system are the same as usual, so if it fits, mark it as reviewed.', 'strona-dobra-kontrolki-bezpieczenstwa' )
					: __( 'You do not need to remember the address: recall where you were at the time and which device you logged in from. If it fits, mark it as reviewed; if not – change the password.', 'strona-dobra-kontrolki-bezpieczenstwa' );
				break;
			default:
				$text = self::titles( $list, 3 ) . '.';
		}

		if ( in_array( $gid, array( 'users_new', 'users_roles', 'users_other', 'passwords', 'plugins', 'files', 'settings', 'other' ), true ) ) {
			list( $who, $own ) = self::who( $list, $usual );
			if ( '' === $advice ) {
				$advice = $own ? __( 'If it was you, click “Mark as reviewed”.', 'strona-dobra-kontrolki-bezpieczenstwa' ) : __( 'Check whether you know who did it. If you do, click “Mark as reviewed”.', 'strona-dobra-kontrolki-bezpieczenstwa' );
			}
		} elseif ( '' === $advice ) {
			$advice = __( 'If you know it, mark it as reviewed.', 'strona-dobra-kontrolki-bezpieczenstwa' );
		}

		return array(
			'id'     => $gid,
			'title'  => self::group_titles()[ $gid ],
			'level'  => $level,
			'count'  => $count,
			'red'    => $red,
			'text'   => $text,
			'who'    => $who,
			'own'    => $own,
			'advice' => $advice,
			'keys'   => wp_list_pluck( $list, 'key' ),
		);
	}

	/** The summary block (plugin page and widget). */
	private static function render_summary( array $summary, $full ) {
		echo '<div class="lampki-summary">';
		echo '<p class="lampki-headline lampki-' . esc_attr( $summary['headline'][0] ) . '"><span class="lampki-dot" aria-hidden="true"></span><strong>' . esc_html( $summary['headline'][1] ) . '</strong></p>';
		if ( $summary['groups'] ) {
			$n_groups = count( $summary['groups'] );
			$reds     = /* translators: %d: number of red lights */ sprintf( _n( '%d red', '%d red', $summary['red'], 'strona-dobra-kontrolki-bezpieczenstwa' ), $summary['red'] );
			$yellows  = /* translators: %d: number of yellow lights */ sprintf( _n( '%d yellow', '%d yellow', $summary['yellow'], 'strona-dobra-kontrolki-bezpieczenstwa' ), $summary['yellow'] );
			$matters  = /* translators: %d: number of matters (groups of lights) */ sprintf( _n( 'in %d matter', 'in %d matters', $n_groups, 'strona-dobra-kontrolki-bezpieczenstwa' ), $n_groups );
			echo '<p class="lampki-muted lampki-total">' . esc_html( /* translators: %1$s: e.g. “3 red”, %2$s: e.g. “2 yellow”, %3$s: e.g. “in 4 matters” */ sprintf( __( 'Total %1$s and %2$s – %3$s, from the most important:', 'strona-dobra-kontrolki-bezpieczenstwa' ), $reds, $yellows, $matters ) ) . '</p>';
			echo '<ul class="lampki-groups">';
			$shown = $full ? $summary['groups'] : array_slice( $summary['groups'], 0, 4 );
			foreach ( $shown as $g ) {
				echo '<li class="lampki-group lampki-' . esc_attr( $g['level'] ) . '">';
				if ( $full ) {
					echo '<label class="lampki-pick" title="' . esc_attr__( 'Select the whole matter for marking', 'strona-dobra-kontrolki-bezpieczenstwa' ) . '"><input type="checkbox" data-lampki-pick-group="' . esc_attr( $g['id'] ) . '" aria-label="' . esc_attr( /* translators: %s: name of the matter */ sprintf( __( 'Select: %s', 'strona-dobra-kontrolki-bezpieczenstwa' ), $g['title'] ) ) . '"></label>';
				}
				echo '<span class="lampki-dot" aria-hidden="true"></span><div class="lampki-group-body">';
				echo '<p class="lampki-group-title"><strong>' . esc_html( $g['title'] ) . '</strong> <span class="lampki-count">' . (int) $g['count'] . '</span>' . ( $g['own'] ? ' <span class="lampki-own">' . esc_html__( 'known account and address', 'strona-dobra-kontrolki-bezpieczenstwa' ) . '</span>' : '' ) . '</p>';
				echo '<p class="lampki-group-text">' . esc_html( $g['text'] ) . '</p>';
				if ( $full ) {
					if ( '' !== $g['who'] ) {
						echo '<p class="lampki-muted">' . esc_html( $g['who'] ) . '</p>';
					}
					echo '<p class="lampki-advice">' . esc_html( $g['advice'] ) . '</p>';
				}
				echo '</div>';
				if ( $full ) {
					echo '<div class="lampki-group-actions"><button type="button" class="button" data-lampki-show="' . esc_attr( $g['id'] ) . '" data-lampki-title="' . esc_attr( $g['title'] ) . '">' . esc_html( /* translators: %d: number of lights */ sprintf( __( 'Show (%d)', 'strona-dobra-kontrolki-bezpieczenstwa' ), $g['count'] ) ) . '</button>';
					echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '" class="lampki-inline" onsubmit="return confirm(' . esc_attr( wp_json_encode( /* translators: %1$s: name of the matter, %2$d: number of lights */ sprintf( __( 'Mark “%1$s” (%2$d) as reviewed?', 'strona-dobra-kontrolki-bezpieczenstwa' ), $g['title'], $g['count'] ) ) ) . ');">';
					wp_nonce_field( 'kontrolki_review' );
					echo '<input type="hidden" name="action" value="kontrolki_review">';
					foreach ( $g['keys'] as $key ) {
						echo '<input type="hidden" name="keys[]" value="' . esc_attr( $key ) . '">';
					}
					echo '<button class="button">' . esc_html__( 'Mark as reviewed', 'strona-dobra-kontrolki-bezpieczenstwa' ) . '</button></form></div>';
				}
				echo '</li>';
			}
			echo '</ul>';
			$rest = array_slice( $summary['groups'], count( $shown ) );
			if ( $rest ) {
				$titles = array();
				foreach ( $rest as $g ) {
					$titles[] = $g['title'] . ' (' . $g['count'] . ')';
				}
				echo '<p class="lampki-muted">' . esc_html( /* translators: %s: list of matters */ sprintf( __( '…and also: %s.', 'strona-dobra-kontrolki-bezpieczenstwa' ), self::join_list( $titles, 6 ) ) ) . '</p>';
			}
		}
		echo '</div>';
	}

	/* ---------------------------------------------------------------------
	 * Menu, widget, page
	 * ------------------------------------------------------------------- */

	public static function admin_menu() {
		// Administrators only: other users do not see the menu item, and the lights are not even calculated for them.
		if ( ! current_user_can( self::CAP ) ) {
			return;
		}
		// The number from the last calculation (at most 2 minutes old on the plugin page, otherwise from the hourly job) –
		// the lights are not recalculated on every screen of the dashboard.
		$cached = get_transient( self::CACHE_KEY );
		$count  = ( is_array( $cached ) && isset( $cached['items'] ) ) ? count( $cached['items'] ) : (int) get_option( self::OPT_COUNT, -1 );
		if ( $count < 0 ) {
			$count = count( self::analyze()['items'] );
		}
		$label = _x( 'Security indicators', 'menu label', 'strona-dobra-kontrolki-bezpieczenstwa' ) . ( $count ? ' <span class="awaiting-mod">' . (int) $count . '</span>' : '' );

		// Its own place in the Settings menu – whether WP Activity Log is there or not.
		add_options_page( __( 'Security indicators', 'strona-dobra-kontrolki-bezpieczenstwa' ), $label, self::CAP, self::PAGE_SLUG, array( __CLASS__, 'render_page' ) );
	}

	private static function page_url() {
		$url = menu_page_url( self::PAGE_SLUG, false );
		return $url ? $url : admin_url( 'options-general.php?page=' . self::PAGE_SLUG );
	}

	public static function dashboard_setup() {
		if ( current_user_can( self::CAP ) ) {
			wp_add_dashboard_widget( 'kontrolki_widget', __( 'Security indicators', 'strona-dobra-kontrolki-bezpieczenstwa' ), array( __CLASS__, 'render_widget' ) );
		}
	}

	private static function counts( array $items ) {
		$red = 0;
		foreach ( $items as $item ) {
			if ( 'red' === $item['level'] ) {
				++$red;
			}
		}
		return array( $red, count( $items ) - $red );
	}

	private static function level_name( $level ) {
		return 'red' === $level ? _x( 'Red', 'light color', 'strona-dobra-kontrolki-bezpieczenstwa' ) : ( 'yellow' === $level ? _x( 'Yellow', 'light color', 'strona-dobra-kontrolki-bezpieczenstwa' ) : _x( 'Green', 'light color', 'strona-dobra-kontrolki-bezpieczenstwa' ) );
	}

	private static function source_name( array $item ) {
		$source = isset( $item['source'] ) ? $item['source'] : 'log';
		if ( 'db' === $source ) {
			return __( 'database check', 'strona-dobra-kontrolki-bezpieczenstwa' );
		}
		if ( 'cert' === $source ) {
			return 'CERT Polska (moje.cert.pl)';
		}
		return 'wf' === $source ? __( 'Wordfence (data from the database)', 'strona-dobra-kontrolki-bezpieczenstwa' ) : __( 'WP Activity Log logs', 'strona-dobra-kontrolki-bezpieczenstwa' );
	}

	/** One line about the Wordfence firewall in the last 7 days. */
	private static function wordfence_line( $scan ) {
		if ( empty( $scan['wordfence']['available'] ) ) {
			return '';
		}
		$b = $scan['wordfence']['blocks'];
		return /* translators: %1$d, %2$d, %3$d: numbers of blocks, the same groups as on the Wordfence dashboard */ sprintf( __( 'Wordfence firewall (7 days) blocked: complex %1$d · brute force %2$d · blocklist %3$d.', 'strona-dobra-kontrolki-bezpieczenstwa' ), (int) $b['complex'], (int) $b['brute'], (int) $b['blacklist'] );
	}

	/** The "Database check" section on the plugin page. */
	private static function render_db_section( array $data, $post_url ) {
		$scan = $data['scan'];
		echo '<h2>' . esc_html__( 'Database check', 'strona-dobra-kontrolki-bezpieczenstwa' ) . '</h2>';
		echo '<form method="post" action="' . esc_url( $post_url ) . '" class="lampki-actions">';
		wp_nonce_field( 'kontrolki_scan' );
		echo '<input type="hidden" name="action" value="kontrolki_scan"><button class="button">' . esc_html__( 'Check the database now', 'strona-dobra-kontrolki-bezpieczenstwa' ) . '</button>';
		echo '<span class="lampki-muted">' . ( $scan ? esc_html( /* translators: %1$s: date and time, %2$s: time span */ sprintf( __( 'Last check: %1$s (%2$s ago). Automatically every hour.', 'strona-dobra-kontrolki-bezpieczenstwa' ), self::fmt_time( $scan['time'] ), human_time_diff( (int) $scan['time'] ) ) ) : esc_html__( 'The database has not been checked yet.', 'strona-dobra-kontrolki-bezpieczenstwa' ) ) . '</span></form>';
		if ( ! $scan ) {
			return;
		}

		$open = array();
		$red  = array();
		foreach ( $data['items'] as $item ) {
			if ( isset( $item['check'] ) ) {
				$open[ $item['check'] ] = ( isset( $open[ $item['check'] ] ) ? $open[ $item['check'] ] : 0 ) + 1;
				if ( 'red' === $item['level'] ) {
					$red[ $item['check'] ] = true;
				}
			}
		}
		echo '<table class="widefat striped lampki-checks"><thead><tr><th>' . esc_html__( 'What was checked', 'strona-dobra-kontrolki-bezpieczenstwa' ) . '</th><th>' . esc_html__( 'Result', 'strona-dobra-kontrolki-bezpieczenstwa' ) . '</th><th>' . esc_html__( 'Details', 'strona-dobra-kontrolki-bezpieczenstwa' ) . '</th></tr></thead><tbody>';
		foreach ( (array) $scan['checks'] as $check ) {
			$n     = 0;
			$flag  = 'yellow';
			foreach ( $check['codes'] as $code ) {
				$n += isset( $open[ $code ] ) ? $open[ $code ] : 0;
				if ( isset( $red[ $code ] ) ) {
					$flag = 'red';
				}
			}
			$failed = ! empty( $check['error'] );
			if ( $failed ) {
				$status = '<span class="lampki-flag lampki-' . ( ! empty( $check['critical'] ) ? 'red' : 'yellow' ) . '"><span class="lampki-dot" aria-hidden="true"></span>' . esc_html__( 'check failed', 'strona-dobra-kontrolki-bezpieczenstwa' ) . '</span>';
			} elseif ( $n ) {
				$status = '<span class="lampki-flag lampki-' . $flag . '"><span class="lampki-dot" aria-hidden="true"></span>' . esc_html( /* translators: %d: number of lights */ sprintf( __( '%d to check', 'strona-dobra-kontrolki-bezpieczenstwa' ), $n ) ) . '</span>';
			} elseif ( ! empty( $check['partial'] ) ) {
				$status = '<span class="lampki-flag lampki-yellow"><span class="lampki-dot" aria-hidden="true"></span>' . esc_html__( 'checked in part', 'strona-dobra-kontrolki-bezpieczenstwa' ) . '</span>';
			} else {
				$status = '<span class="lampki-flag lampki-green"><span class="lampki-dot" aria-hidden="true"></span>' . esc_html__( 'all right', 'strona-dobra-kontrolki-bezpieczenstwa' ) . '</span>';
			}
			$note = (string) $check['note'];
			if ( $failed ) {
				$note = /* translators: %s: database error message */ sprintf( __( 'Error: %s. The results of the last successful check are shown.', 'strona-dobra-kontrolki-bezpieczenstwa' ), self::clip( (string) $check['error'], 300 ) ) . ( '' !== $note ? ' · ' . $note : '' );
			}
			echo '<tr><td>' . esc_html( $check['label'] ) . '</td><td>' . wp_kses_post( $status ) . '</td><td class="lampki-muted">' . esc_html( $note ) . '</td></tr>'; // $status is built above from safe parts.
		}
		echo '</tbody></table>';

		if ( ! empty( $scan['wordfence']['available'] ) ) {
			echo '<h3>Wordfence</h3><p>' . esc_html( self::wordfence_line( $scan ) ) . '</p>';
			if ( ! empty( $scan['wordfence']['types'] ) ) {
				$types = array();
				foreach ( $scan['wordfence']['types'] as $type ) {
					$types[] = $type[0] . ' (' . (int) $type[1] . ')';
				}
				echo '<p>' . esc_html( /* translators: %s: list of attack types with counts */ sprintf( __( 'Most frequent attacks stopped by the firewall: %s.', 'strona-dobra-kontrolki-bezpieczenstwa' ), implode( ', ', $types ) ) ) . '</p>';
			} else {
				echo '<p class="lampki-muted">' . esc_html__( 'In the last 7 days Live Traffic has no attacks stopped by the firewall rules (e.g. SQL injection attempts).', 'strona-dobra-kontrolki-bezpieczenstwa' ) . '</p>';
			}
			echo '<p class="lampki-muted">' . esc_html__( 'Blocked attacks are information, not a light – the firewall did its job. A light comes on only when someone later logged in from a blocked address or the Wordfence scanner reported a high or critical problem.', 'strona-dobra-kontrolki-bezpieczenstwa' ) . '</p>';
		}
	}

	/* ---------------------------------------------------------------------
	 * Security status on the widget: a few fixed settings that are worth having on.
	 * These are not lights (they do not light up, they do not need marking) – just a preview.
	 * ------------------------------------------------------------------- */

	private static function wf_option( $key ) {
		if ( ! class_exists( 'wfConfig' ) || ! is_callable( array( 'wfConfig', 'get' ) ) ) {
			return null;
		}
		try {
			return call_user_func( array( 'wfConfig', 'get' ), $key );
		} catch ( \Throwable $e ) {
			return null;
		}
	}

	/** Rows: array( name, level green/yellow/red, value, hint ). */
	public static function status_rows( $data = null ) {
		$data = is_array( $data ) ? $data : self::analyze();
		$rows = array();

		$https  = function_exists( 'wp_is_using_https' ) ? wp_is_using_https() : is_ssl();
		$rows[] = array( __( 'HTTPS connection', 'strona-dobra-kontrolki-bezpieczenstwa' ), $https ? 'green' : 'red', $https ? _x( 'active', 'HTTPS connection', 'strona-dobra-kontrolki-bezpieczenstwa' ) : _x( 'none', 'HTTPS connection', 'strona-dobra-kontrolki-bezpieczenstwa' ), $https ? '' : __( 'The site works without encryption – passwords go in plain text when logging in. Turn on an SSL certificate with your hosting company.', 'strona-dobra-kontrolki-bezpieczenstwa' ), 'https' );

		if ( class_exists( 'wfConfig' ) ) {
			$mode = '';
			try {
				if ( class_exists( 'wfFirewall' ) ) {
					$firewall = new \wfFirewall();
					$mode     = is_callable( array( $firewall, 'firewallMode' ) ) ? (string) $firewall->firewallMode() : '';
				}
			} catch ( \Throwable $e ) {
				$mode = '';
			}
			if ( 'enabled' === $mode ) {
				$rows[] = array( __( 'Wordfence firewall', 'strona-dobra-kontrolki-bezpieczenstwa' ), 'green', _x( 'on', 'firewall', 'strona-dobra-kontrolki-bezpieczenstwa' ), '', 'firewall' );
			} elseif ( 'learning-mode' === $mode ) {
				$rows[] = array( __( 'Wordfence firewall', 'strona-dobra-kontrolki-bezpieczenstwa' ), 'yellow', __( 'learning mode', 'strona-dobra-kontrolki-bezpieczenstwa' ), __( 'For now the firewall is only learning and does not block attacks. After a week switch it in Wordfence → Firewall to “Enabled and Protecting”.', 'strona-dobra-kontrolki-bezpieczenstwa' ), 'firewall' );
			} elseif ( 'disabled' === $mode ) {
				$rows[] = array( __( 'Wordfence firewall', 'strona-dobra-kontrolki-bezpieczenstwa' ), 'red', _x( 'off', 'firewall', 'strona-dobra-kontrolki-bezpieczenstwa' ), __( 'Turn it on in Wordfence → Firewall.', 'strona-dobra-kontrolki-bezpieczenstwa' ), 'firewall' );
			}

			$brute  = (bool) self::wf_option( 'loginSecurityEnabled' );
			$rows[] = array( __( 'Login protection', 'strona-dobra-kontrolki-bezpieczenstwa' ), $brute ? 'green' : 'yellow', $brute ? _x( 'on', 'login protection', 'strona-dobra-kontrolki-bezpieczenstwa' ) : _x( 'off', 'login protection', 'strona-dobra-kontrolki-bezpieczenstwa' ), $brute ? '' : __( 'Blocking of password guessing – it is turned on in Wordfence → All Options → Brute Force Protection.', 'strona-dobra-kontrolki-bezpieczenstwa' ) );

			$scan_time = (int) self::wf_option( 'scanTime' );
			$issues    = isset( $data['scan']['wordfence']['issues'] ) ? $data['scan']['wordfence']['issues'] : null;
			if ( $issues ) {
				$rows[] = array( __( 'Wordfence scan', 'strona-dobra-kontrolki-bezpieczenstwa' ), 'red', /* translators: %d: number of scanner issues */ sprintf( _n( '%d problem', '%d problems', (int) $issues, 'strona-dobra-kontrolki-bezpieczenstwa' ), (int) $issues ), __( 'Details and fix: Wordfence → Scan.', 'strona-dobra-kontrolki-bezpieczenstwa' ) );
			} elseif ( $scan_time <= 0 ) {
				$rows[] = array( __( 'Wordfence scan', 'strona-dobra-kontrolki-bezpieczenstwa' ), 'yellow', __( 'not yet run', 'strona-dobra-kontrolki-bezpieczenstwa' ), __( 'Run a scan in Wordfence → Scan.', 'strona-dobra-kontrolki-bezpieczenstwa' ) );
			} else {
				$old    = time() - $scan_time > 3 * DAY_IN_SECONDS;
				$rows[] = array( __( 'Wordfence scan', 'strona-dobra-kontrolki-bezpieczenstwa' ), $old ? 'yellow' : 'green', /* translators: %s: time span */ sprintf( __( 'clean · %s ago', 'strona-dobra-kontrolki-bezpieczenstwa' ), human_time_diff( $scan_time ) ), $old ? __( 'The last scan was long ago – check whether automatic scanning in Wordfence works.', 'strona-dobra-kontrolki-bezpieczenstwa' ) : '' );
			}
		}

		$cert = self::cert_status();
		if ( $cert ) {
			$rows[] = $cert;
		}

		$editor = ! ( defined( 'DISALLOW_FILE_EDIT' ) && DISALLOW_FILE_EDIT );
		$rows[] = array( __( 'File editor in the dashboard', 'strona-dobra-kontrolki-bezpieczenstwa' ), $editor ? 'yellow' : 'green', $editor ? _x( 'on', 'file editor', 'strona-dobra-kontrolki-bezpieczenstwa' ) : _x( 'off', 'file editor', 'strona-dobra-kontrolki-bezpieczenstwa' ), $editor ? __( 'Someone who takes over an administrator account can change the site\'s code through it. It is turned off in the wp-config.php file:', 'strona-dobra-kontrolki-bezpieczenstwa' ) . " define( 'DISALLOW_FILE_EDIT', true );" : '' );

		return $rows;
	}

	private static function render_status( array $rows ) {
		if ( ! $rows ) {
			return;
		}
		echo '<h3 class="lampki-sec-title">' . esc_html__( 'Security status', 'strona-dobra-kontrolki-bezpieczenstwa' ) . '</h3><ul class="lampki-sec">';
		foreach ( $rows as $row ) {
			echo '<li class="lampki-' . esc_attr( $row[1] ) . '"><span class="lampki-sec-name"><span class="lampki-dot" aria-hidden="true"></span>' . esc_html( $row[0] ) . '</span><span class="lampki-sec-value">' . esc_html( $row[2] ) . '</span>';
			if ( '' !== $row[3] && 'green' !== $row[1] ) {
				echo '<span class="lampki-sec-hint">' . esc_html( $row[3] ) . '</span>';
			}
			echo '</li>';
		}
		echo '</ul>';
	}

	public static function render_widget() {
		self::db_scan(); // Runs only if the last check is older than an hour – the dashboard must not show old results as current.
		$data = self::analyze();
		self::print_assets();
		echo '<div class="lampki">';
		self::render_health( $data['health'], false );
		self::render_summary( self::summary(), false );
		/**
		 * Whether to show the "Security status" list in the widget (HTTPS, Wordfence, file editor).
		 * Another plugin that shows the same information on the dashboard can hide it by returning false.
		 */
		if ( apply_filters( 'kontrolki_widget_status', true ) ) {
			self::render_status( self::status_rows( $data ) );
		}
		self::render_noise( $data );
		if ( $data['scan'] ) {
			echo '<p class="lampki-muted">' . esc_html( /* translators: %s: time span */ sprintf( __( 'Database checked %s ago.', 'strona-dobra-kontrolki-bezpieczenstwa' ), human_time_diff( (int) $data['scan']['time'] ) ) ) . ' ' . esc_html( self::wordfence_line( $data['scan'] ) ) . '</p>';
		} else {
			echo '<p class="lampki-muted">' . esc_html__( 'The database has not been checked yet – open the details.', 'strona-dobra-kontrolki-bezpieczenstwa' ) . '</p>';
		}
		echo '<p><a class="button button-primary" href="' . esc_url( self::page_url() ) . '">' . esc_html__( 'Open Security indicators', 'strona-dobra-kontrolki-bezpieczenstwa' ) . '</a></p>';
		echo '</div>';
	}

	private static function render_health( array $health, $with_buttons ) {
		foreach ( $health as $p ) {
			echo '<div class="lampki-health lampki-' . esc_attr( $p[0] ) . '"><span class="lampki-dot" aria-hidden="true"></span><div><strong>' . ( 'red' === $p[0] ? esc_html__( 'Problem with the lights:', 'strona-dobra-kontrolki-bezpieczenstwa' ) : ( 'info' === $p[0] ? esc_html__( 'Information:', 'strona-dobra-kontrolki-bezpieczenstwa' ) : esc_html__( 'Note:', 'strona-dobra-kontrolki-bezpieczenstwa' ) ) ) . ' </strong>' . esc_html( $p[2] );
			if ( $with_buttons && 'version' === $p[1] ) {
				echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '" class="lampki-inline">';
				wp_nonce_field( 'kontrolki_accept_version' );
				echo '<input type="hidden" name="action" value="kontrolki_accept_version"><button class="button">' . esc_html( /* translators: %s: WP Activity Log version */ sprintf( __( 'I checked, it works with version %s', 'strona-dobra-kontrolki-bezpieczenstwa' ), self::wsal_version() ) ) . '</button></form>';
			}
			echo '</div></div>';
		}
	}

	private static function render_noise( array $data ) {
		if ( $data['noise']['count'] ) {
			$n   = (int) $data['noise']['count'];
			$ips = (int) $data['noise']['ips'];
			$fails = /* translators: %s: number of failed logins */ sprintf( _n( '%s failed login', '%s failed logins', $n, 'strona-dobra-kontrolki-bezpieczenstwa' ), number_format_i18n( $n ) );
			$from  = /* translators: %s: number of IP addresses */ sprintf( _n( 'from %s IP address', 'from %s IP addresses', $ips, 'strona-dobra-kontrolki-bezpieczenstwa' ), number_format_i18n( $ips ) );
			echo '<p class="lampki-muted">' . esc_html( /* translators: %1$s: e.g. “120 failed logins”, %2$s: e.g. “from 14 IP addresses” */ sprintf( __( 'Background noise (no light): %1$s %2$s, without a later successful login. These are usually bots.', 'strona-dobra-kontrolki-bezpieczenstwa' ), $fails, $from ) ) . '</p>';
		}
		if ( $data['truncated'] ) {
			echo '<p class="lampki-muted">' . esc_html( /* translators: %d: number of log entries */ sprintf( __( 'There were very many failed logins – the last %d were analyzed.', 'strona-dobra-kontrolki-bezpieczenstwa' ), self::MAX_FAIL_ROWS ) ) . '</p>';
		}
	}

	public static function render_page() {
		if ( ! current_user_can( self::CAP ) ) {
			return;
		}
		self::db_scan(); // Runs only if the last check is older than an hour.
		$data     = self::analyze();
		$settings = self::settings();
		$summary  = self::summary();
		// Pages of 100 lights, so that a site with very many lights still opens quickly.
		$pages    = max( 1, (int) ceil( count( $data['items'] ) / self::MAX_ON_PAGE ) );
		$page_no  = isset( $_GET['lampki_page'] ) ? min( $pages, max( 1, absint( $_GET['lampki_page'] ) ) ) : 1; // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- only the page number of a list.
		$offset   = ( $page_no - 1 ) * self::MAX_ON_PAGE;
		$items    = array_slice( $data['items'], $offset, self::MAX_ON_PAGE );
		$post_url = admin_url( 'admin-post.php' );
		self::print_assets();

		echo '<div class="wrap lampki">';
		echo '<h1>' . esc_html__( 'Security indicators', 'strona-dobra-kontrolki-bezpieczenstwa' ) . '</h1>';
		self::render_health( $data['health'], true );
		self::render_summary( $summary, true );

		if ( $items ) {
			$all_texts = array();
			echo '<div class="lampki-actions">';
			echo '<button type="button" class="button button-primary" data-lampki-copy="lampki-summary-text">' . esc_html__( 'Copy summary', 'strona-dobra-kontrolki-bezpieczenstwa' ) . '</button> ';
			echo '<button type="button" class="button" data-lampki-copy="lampki-all">' . esc_html__( 'Copy all details', 'strona-dobra-kontrolki-bezpieczenstwa' ) . '</button> ';
			// The form lists every light shown in this page view – one that comes on later is not marked by accident.
			$every = array_slice( wp_list_pluck( $data['items'], 'key' ), 0, 1000 );
			echo '<form method="post" action="' . esc_url( $post_url ) . '" class="lampki-inline" onsubmit="return confirm(' . esc_attr( wp_json_encode( /* translators: %d: number of lights */ sprintf( _n( 'Mark %d light as reviewed?', 'Mark all %d lights as reviewed?', count( $every ), 'strona-dobra-kontrolki-bezpieczenstwa' ), count( $every ) ) ) ) . ');">';
			wp_nonce_field( 'kontrolki_review' );
			echo '<input type="hidden" name="action" value="kontrolki_review">';
			foreach ( $every as $key ) {
				echo '<input type="hidden" name="keys[]" value="' . esc_attr( $key ) . '">';
			}
			echo '<button class="button">' . esc_html__( 'Mark all as reviewed', 'strona-dobra-kontrolki-bezpieczenstwa' ) . '</button></form>';
			echo '</div>';
			echo '<textarea id="lampki-summary-text" class="lampki-hidden" readonly aria-hidden="true">' . esc_textarea( $summary['text'] ) . '</textarea>';

			echo '<details class="lampki-details" id="lampki-details"' . ( $page_no > 1 ? ' open' : '' ) . '><summary>' . esc_html( /* translators: %d: number of lights */ sprintf( __( 'All lights with details (%d) – to copy and send', 'strona-dobra-kontrolki-bezpieczenstwa' ), count( $data['items'] ) ) ) . '</summary>';
			echo '<p class="lampki-filter" hidden>' . esc_html__( 'Showing only:', 'strona-dobra-kontrolki-bezpieczenstwa' ) . ' <strong></strong> · <button type="button" class="button-link" data-lampki-show="">' . esc_html__( 'show all', 'strona-dobra-kontrolki-bezpieczenstwa' ) . '</button></p>';

			foreach ( $items as $i => $item ) {
				$i          += $offset;
				$text        = self::copy_text( $item );
				$all_texts[] = $text;
				$text_id     = 'lampki-text-' . $i;
				echo '<div class="lampki-card lampki-' . esc_attr( $item['level'] ) . '" data-lampki-group="' . esc_attr( self::group_of( $item ) ) . '">';
				echo '<div class="lampki-card-head"><label class="lampki-pick" title="' . esc_attr__( 'Select for marking', 'strona-dobra-kontrolki-bezpieczenstwa' ) . '"><input type="checkbox" name="keys[]" value="' . esc_attr( $item['key'] ) . '" form="lampki-bulk" data-lampki-pick aria-label="' . esc_attr( /* translators: %s: name of the matter */ sprintf( __( 'Select: %s', 'strona-dobra-kontrolki-bezpieczenstwa' ), $item['title'] ) ) . '"></label><span class="lampki-dot" aria-hidden="true"></span><span class="lampki-tag">' . esc_html( self::level_name( $item['level'] ) ) . '</span> <span class="lampki-rule">' . esc_html( $item['rule'] ) . '</span><span class="lampki-source">' . esc_html( self::source_name( $item ) ) . '</span></div>';
				echo '<p class="lampki-title">' . esc_html( $item['title'] ) . '</p>';
				echo '<p class="lampki-meta"><span title="' . esc_attr( self::fmt_time( $item['time'] ) ) . '">' . esc_html( self::fmt_time( $item['time'] ) ) . ' (' . esc_html( /* translators: %s: time span, e.g. 2 hours */ sprintf( __( '%s ago', 'strona-dobra-kontrolki-bezpieczenstwa' ), human_time_diff( (int) $item['time'] ) ) ) . ')</span>';
				if ( '' !== $item['ip'] ) {
					echo ' · IP: <code>' . esc_html( $item['ip'] ) . '</code>';
				}
				if ( '' !== $item['user'] ) {
					echo ' · ' . esc_html__( 'User:', 'strona-dobra-kontrolki-bezpieczenstwa' ) . ' ' . esc_html( $item['user'] );
				}
				if ( $item['ids'] ) {
					echo ' · ' . esc_html__( 'Entry ID:', 'strona-dobra-kontrolki-bezpieczenstwa' ) . ' ' . esc_html( implode( ', ', array_slice( $item['ids'], 0, 5 ) ) ) . ( count( $item['ids'] ) > 5 ? ', …' : '' );
				}
				echo '</p>';
				echo '<details><summary>' . esc_html__( 'Details', 'strona-dobra-kontrolki-bezpieczenstwa' ) . '</summary><textarea id="' . esc_attr( $text_id ) . '" readonly rows="' . (int) min( 18, substr_count( $text, "\n" ) + 2 ) . '">' . esc_textarea( $text ) . '</textarea></details>';
				echo '<div class="lampki-card-actions"><button type="button" class="button" data-lampki-copy="' . esc_attr( $text_id ) . '">' . esc_html__( 'Copy', 'strona-dobra-kontrolki-bezpieczenstwa' ) . '</button> ';
				echo '<form method="post" action="' . esc_url( $post_url ) . '" class="lampki-inline">';
				wp_nonce_field( 'kontrolki_review' );
				echo '<input type="hidden" name="action" value="kontrolki_review"><input type="hidden" name="keys[]" value="' . esc_attr( $item['key'] ) . '"><button class="button">' . esc_html__( 'Mark as reviewed', 'strona-dobra-kontrolki-bezpieczenstwa' ) . '</button></form></div>';
				echo '</div>';
			}
			if ( $pages > 1 ) {
				echo '<p class="lampki-muted lampki-pages">' . esc_html( /* translators: %1$d: first light shown, %2$d: last light shown, %3$d: all lights */ sprintf( __( 'Showing %1$d–%2$d of %3$d.', 'strona-dobra-kontrolki-bezpieczenstwa' ), $offset + 1, $offset + count( $items ), count( $data['items'] ) ) );
				if ( $page_no > 1 ) {
					echo ' <a class="button" href="' . esc_url( add_query_arg( 'lampki_page', $page_no - 1, self::page_url() ) . '#lampki-details' ) . '">' . esc_html__( '← Previous', 'strona-dobra-kontrolki-bezpieczenstwa' ) . '</a>';
				}
				if ( $page_no < $pages ) {
					echo ' <a class="button" href="' . esc_url( add_query_arg( 'lampki_page', $page_no + 1, self::page_url() ) . '#lampki-details' ) . '">' . esc_html__( 'Next →', 'strona-dobra-kontrolki-bezpieczenstwa' ) . '</a>';
				}
				echo '</p>';
			}
			echo '</details>';
			echo '<textarea id="lampki-all" class="lampki-hidden" readonly aria-hidden="true">' . esc_textarea( implode( "\n\n----------\n\n", $all_texts ) ) . '</textarea>';
		}

		self::render_noise( $data );
		self::render_db_section( $data, $post_url );
		self::render_cert_section( $settings, $post_url );

		echo '<h2>' . esc_html__( 'How the lights work', 'strona-dobra-kontrolki-bezpieczenstwa' ) . '</h2><ul class="lampki-help">';
		echo '<li><strong>' . esc_html__( 'Red:', 'strona-dobra-kontrolki-bezpieczenstwa' ) . '</strong> ' . esc_html( /* translators: %d: number of failed attempts from the settings */ sprintf( _n( 'an event to which WP Activity Log gave critical severity (e.g. a new user, a role change, installing a plugin or theme, a change of the site address), or a successful login from an IP address that earlier had at least %d failed attempt.', 'an event to which WP Activity Log gave critical severity (e.g. a new user, a role change, installing a plugin or theme, a change of the site address), or a successful login from an IP address that earlier had at least %d failed attempts.', (int) $settings['fail_before_ok'], 'strona-dobra-kontrolki-bezpieczenstwa' ), (int) $settings['fail_before_ok'] ) ) . '</li>';
		echo '<li><strong>' . esc_html__( 'Yellow:', 'strona-dobra-kontrolki-bezpieczenstwa' ) . '</strong> ' . esc_html( /* translators: %1$d: number of failed logins (at least 2), %2$d: number of days (at least 7) */ sprintf( __( 'an event with high severity (e.g. editing plugin or theme files, activating or deactivating a plugin, a password change), at least %1$d failed logins to an existing account from one IP, or an administrator login from an IP address that was not in the logs for %2$d days.', 'strona-dobra-kontrolki-bezpieczenstwa' ), (int) $settings['fail_yellow'], (int) $settings['newip_days'] ) ) . '</li>';
		echo '<li>' . esc_html__( 'You can also tick the boxes next to matters or single lights one by one and mark all the ticked ones at once with the button at the bottom of the screen.', 'strona-dobra-kontrolki-bezpieczenstwa' ) . '</li>';
		echo '<li>' . wp_kses_post( /* translators: %s: the “Mark as reviewed” button label */ sprintf( esc_html__( 'If you changed something yourself, click %s. With failed logins the light comes on again only when new attempts come from that IP.', 'strona-dobra-kontrolki-bezpieczenstwa' ), '<em>' . esc_html__( 'Mark as reviewed', 'strona-dobra-kontrolki-bezpieczenstwa' ) . '</em>' ) ) . '</li>';
		echo '<li><strong>' . esc_html__( 'Database check', 'strona-dobra-kontrolki-bezpieczenstwa' ) . '</strong> ' . esc_html__( '(every hour): administrator accounts read straight from the database (including those hidden in the dashboard), roles with administrative capabilities, important settings changed in the database without a trace in the logs (a typical result of SQL injection), suspicious code in posts, comments and options, new tables, database account privileges and Wordfence data. The first time it will show accounts and code to confirm once.', 'strona-dobra-kontrolki-bezpieczenstwa' ) . '</li>';
		echo '<li><strong>' . esc_html__( 'Traces of known attacks:', 'strona-dobra-kontrolki-bezpieczenstwa' ) . '</strong> ' . esc_html__( 'application passwords read straight from the database (including those created by a script, which WP Activity Log does not record), accounts with names like “firstname.lastname27@…” and files in wp-content/mu-plugins and drop-ins – this is what the attack on customers of a Polish hosting company looked like in December 2026.', 'strona-dobra-kontrolki-bezpieczenstwa' ) . '</li>';
		echo '<li><strong>CERT Polska</strong> ' . esc_html__( '(if you connect it): results of scanning the site from the outside from moje.cert.pl – high reports as red lights, medium ones and password leaks as yellow. The plugin fetches them every 6 hours, read-only, with the token saved in the wp-config.php file.', 'strona-dobra-kontrolki-bezpieczenstwa' ) . '</li>';
		echo '<li>' . esc_html__( 'The plugin only reads logs, the database and files – it does not change anything in them.', 'strona-dobra-kontrolki-bezpieczenstwa' ) . '</li>';
		echo '</ul>';

		echo '<h2>' . esc_html__( 'Settings', 'strona-dobra-kontrolki-bezpieczenstwa' ) . '</h2>';
		echo '<form method="post" action="' . esc_url( $post_url ) . '">';
		wp_nonce_field( 'kontrolki_settings' );
		echo '<input type="hidden" name="action" value="kontrolki_settings"><table class="form-table" role="presentation">';
		echo '<tr><th scope="row"><label for="lampki-email">' . esc_html__( 'E-mail for notifications', 'strona-dobra-kontrolki-bezpieczenstwa' ) . '</label></th><td><input type="email" class="regular-text" id="lampki-email" name="email" value="' . esc_attr( $settings['email'] ) . '"><p class="description">' . esc_html__( 'Every hour the plugin checks the logs and sends an e-mail when a new red light comes on. Leave empty to turn e-mails off.', 'strona-dobra-kontrolki-bezpieczenstwa' ) . '</p></td></tr>';
		echo '<tr><th scope="row">' . esc_html__( 'Yellow lights in e-mails', 'strona-dobra-kontrolki-bezpieczenstwa' ) . '</th><td><label><input type="checkbox" name="email_yellow" value="1"' . checked( 1, (int) $settings['email_yellow'], false ) . '> ' . esc_html__( 'Send e-mails for yellow lights too', 'strona-dobra-kontrolki-bezpieczenstwa' ) . '</label></td></tr>';
		echo '<tr><th scope="row">' . esc_html__( 'Details in e-mails', 'strona-dobra-kontrolki-bezpieczenstwa' ) . '</th><td><label><input type="checkbox" name="email_details" value="1"' . checked( 1, (int) $settings['email_details'], false ) . '> ' . esc_html__( 'Put the full details of each light in the e-mail', 'strona-dobra-kontrolki-bezpieczenstwa' ) . '</label><p class="description">' . esc_html__( 'Off: the e-mail says only what lit up and when, with a link to the plugin page. Details (IP addresses, account names, code fragments) pass through mail servers and stay in mailboxes – turn them on only if that is all right for you.', 'strona-dobra-kontrolki-bezpieczenstwa' ) . '</p></td></tr>';
		echo '<tr><th scope="row"><label for="lampki-days">' . esc_html__( 'Analyzed period', 'strona-dobra-kontrolki-bezpieczenstwa' ) . '</label></th><td><input type="number" min="1" max="30" id="lampki-days" name="window_days" value="' . (int) $settings['window_days'] . '"> ' . esc_html( _x( 'days', 'after a number field', 'strona-dobra-kontrolki-bezpieczenstwa' ) ) . '</td></tr>';
		echo '<tr><th scope="row"><label for="lampki-fy">' . esc_html__( 'Yellow for failed logins', 'strona-dobra-kontrolki-bezpieczenstwa' ) . '</label></th><td><input type="number" min="2" max="100" id="lampki-fy" name="fail_yellow" value="' . (int) $settings['fail_yellow'] . '"> ' . esc_html__( 'attempts on an existing account from one IP', 'strona-dobra-kontrolki-bezpieczenstwa' ) . '</td></tr>';
		echo '<tr><th scope="row"><label for="lampki-fo">' . esc_html__( 'Red for a successful login', 'strona-dobra-kontrolki-bezpieczenstwa' ) . '</label></th><td><input type="number" min="1" max="50" id="lampki-fo" name="fail_before_ok" value="' . (int) $settings['fail_before_ok'] . '"> ' . esc_html__( 'failed attempts earlier from the same IP', 'strona-dobra-kontrolki-bezpieczenstwa' ) . '</td></tr>';
		echo '<tr><th scope="row"><label for="lampki-nd">' . esc_html__( 'New administrator IP address', 'strona-dobra-kontrolki-bezpieczenstwa' ) . '</label></th><td>' . esc_html__( 'not in the logs for', 'strona-dobra-kontrolki-bezpieczenstwa' ) . ' <input type="number" min="7" max="365" id="lampki-nd" name="newip_days" value="' . (int) $settings['newip_days'] . '"> ' . esc_html( _x( 'days', 'after a number field', 'strona-dobra-kontrolki-bezpieczenstwa' ) ) . '</td></tr>';
		$cert_token = self::cert_token();
		echo '<tr><th scope="row">CERT Polska</th><td><label><input type="checkbox" name="cert_on" value="1"' . checked( 1, (int) $settings['cert_on'], false ) . '> ' . esc_html__( 'Fetch scan results and information about password leaks from moje.cert.pl', 'strona-dobra-kontrolki-bezpieczenstwa' ) . '</label>';
		echo '<p><strong>' . esc_html__( 'API token:', 'strona-dobra-kontrolki-bezpieczenstwa' ) . '</strong> ';
		if ( '' !== $cert_token ) {
			echo '<span class="lampki-flag lampki-green"><span class="lampki-dot" aria-hidden="true"></span>' . esc_html( /* translators: %s: the last 4 characters of the token */ sprintf( __( 'is in the wp-config.php file (ends with …%s)', 'strona-dobra-kontrolki-bezpieczenstwa' ), substr( $cert_token, -4 ) ) ) . '</span>';
		} else {
			echo '<span class="lampki-flag lampki-yellow"><span class="lampki-dot" aria-hidden="true"></span>' . esc_html__( 'is not in the wp-config.php file yet', 'strona-dobra-kontrolki-bezpieczenstwa' ) . '</span>';
		}
		echo '</p>';
		echo '<p class="description">' . wp_kses_post( /* translators: %s: the placeholder in the line of code below */ sprintf( esc_html__( 'You create the token in moje.cert.pl → Your API tokens. Add it to the wp-config.php file on the server, above the line “That’s all, stop editing”, in place of %s:', 'strona-dobra-kontrolki-bezpieczenstwa' ), '<em>' . /* translators: placeholder in a line of PHP code; letters, digits and hyphens only */ esc_html__( 'paste-token-here', 'strona-dobra-kontrolki-bezpieczenstwa' ) . '</em>' ) ) . '</p>';
		echo '<p><input type="text" class="large-text code" readonly value="' . esc_attr( self::cert_config_line() ) . '" data-kontrolki-select aria-label="' . esc_attr__( 'Line for the wp-config.php file', 'strona-dobra-kontrolki-bezpieczenstwa' ) . '"></p>';
		echo '<p class="description">' . esc_html__( 'The token is deliberately not entered in the dashboard: it does not end up in the database or its backups, and someone who takes over an account in the dashboard will neither see it nor replace it (someone who can run code on the server can still read it).', 'strona-dobra-kontrolki-bezpieczenstwa' ) . '</p>';
		echo '<p><label for="lampki-cert-domain">' . esc_html__( 'Domain', 'strona-dobra-kontrolki-bezpieczenstwa' ) . '</label><br><input type="text" class="regular-text code" id="lampki-cert-domain" name="cert_domain" value="' . esc_attr( $settings['cert_domain'] ) . '" placeholder="' . esc_attr( self::clean_domain( (string) wp_parse_url( home_url(), PHP_URL_HOST ) ) ) . '"> <span class="lampki-muted">' . esc_html__( 'empty = the address of this site', 'strona-dobra-kontrolki-bezpieczenstwa' ) . '</span></p>';
		echo '<p><label for="lampki-cert-org">' . esc_html__( 'Organization ID', 'strona-dobra-kontrolki-bezpieczenstwa' ) . '</label><br><input type="text" class="regular-text code" id="lampki-cert-org" name="cert_org" value="' . esc_attr( $settings['cert_org'] ) . '"> <span class="lampki-muted">' . esc_html__( 'usually not needed – the plugin finds the organization by the domain itself', 'strona-dobra-kontrolki-bezpieczenstwa' ) . '</span></p>';
		echo '<p class="description">' . esc_html__( 'The plugin connects only to moje.cert.pl, read-only: every 6 hours (after a failed attempt – after 2 hours), when the CERT settings are saved and when you click “Fetch now”. It sends there only the token, the domain name and the organization ID. From leaks it takes only their number and date – never addresses or passwords.', 'strona-dobra-kontrolki-bezpieczenstwa' ) . ' <a href="https://moje.cert.pl/terms/" target="_blank" rel="noopener noreferrer">' . esc_html__( 'moje.cert.pl terms', 'strona-dobra-kontrolki-bezpieczenstwa' ) . '</a> · <a href="https://moje.cert.pl/privacy-policy/" target="_blank" rel="noopener noreferrer">' . esc_html__( 'privacy policy', 'strona-dobra-kontrolki-bezpieczenstwa' ) . '</a>.</p>';
		echo '</td></tr>';
		$murl = self::monitor_url();
		echo '<tr><th scope="row">' . esc_html__( 'External monitor', 'strona-dobra-kontrolki-bezpieczenstwa' ) . '</th><td><label><input type="checkbox" name="monitor_on" value="1"' . checked( 1, (int) $settings['monitor_on'], false ) . '> ' . esc_html__( 'Turn on an address for an external monitor', 'strona-dobra-kontrolki-bezpieczenstwa' ) . '</label>';
		if ( $murl ) {
			// The button belongs to a separate form below (the form attribute), so that it stands next to the address it concerns.
			echo '<p class="lampki-monitor-url"><input type="text" class="code" readonly value="' . esc_attr( $murl ) . '" data-kontrolki-select aria-label="' . esc_attr__( 'Address for the monitor', 'strona-dobra-kontrolki-bezpieczenstwa' ) . '"> <button type="submit" class="button" form="kontrolki-monitor-key">' . esc_html__( 'Generate a new key', 'strona-dobra-kontrolki-bezpieczenstwa' ) . '</button></p>';
			echo '<p class="description">' . esc_html__( 'The key is the end of the address. Generate a new one when the address has fallen into the wrong hands – the old one will then stop working, so the new address has to be pasted into the monitor. Turning the monitor off deletes the key; turning it on again creates a new address.', 'strona-dobra-kontrolki-bezpieczenstwa' ) . '</p>';
			echo '<p class="description">' . wp_kses_post( /* translators: %s: name of an HTTP header */ sprintf( esc_html__( 'If your monitor can send its own headers, you can give the key in the %s header instead of the address – then it does not end up in server logs.', 'strona-dobra-kontrolki-bezpieczenstwa' ), '<code>X-Kontrolki-Key</code>' ) ) . '</p>';
			echo '<p class="description">' . wp_kses_post( /* translators: %1$s: the OK keyword, %2$s: the alarm keyword */ sprintf( esc_html__( 'Word to check: %1$s. The address responds %2$s when a red light is on, when the check itself failed or is out of date, when the site is not on HTTPS, and when the Wordfence firewall is off.', 'strona-dobra-kontrolki-bezpieczenstwa' ), '<code>' . esc_html( self::MONITOR_OK ) . '</code>', '<code>' . esc_html( self::MONITOR_ALARM ) . '</code>' ) ) . '</p>';
		}
		echo '<p class="description">' . wp_kses_post( /* translators: %s: the OK keyword */ sprintf( esc_html__( 'For detecting that the plugin was deactivated or deleted, or that the site stopped working – a deactivated plugin cannot notify anyone by itself then. In a free monitor (e.g. UptimeRobot) add a monitor of the “Keyword” type, paste the address and the word %s, with a notification when the word is missing. Only the people you give the address to know it – do not publish it.', 'strona-dobra-kontrolki-bezpieczenstwa' ), '<code>' . esc_html( self::MONITOR_OK ) . '</code>' ) ) . '</p></td></tr>';
		echo '</table><p><button class="button button-primary">' . esc_html__( 'Save settings', 'strona-dobra-kontrolki-bezpieczenstwa' ) . '</button></p></form>';
		if ( $murl ) {
			echo '<form id="kontrolki-monitor-key" method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '" data-kontrolki-confirm="' . esc_attr__( 'The old address will stop working – you will need to paste the new one into the monitor. Continue?', 'strona-dobra-kontrolki-bezpieczenstwa' ) . '">';
			wp_nonce_field( 'kontrolki_monitor_key' );
			echo '<input type="hidden" name="action" value="kontrolki_monitor_key"></form>';
		}

		echo '<form method="post" action="' . esc_url( $post_url ) . '">';
		wp_nonce_field( 'kontrolki_test_email' );
		echo '<input type="hidden" name="action" value="kontrolki_test_email"><p><button class="button">' . esc_html__( 'Send a test e-mail', 'strona-dobra-kontrolki-bezpieczenstwa' ) . '</button> <span class="lampki-muted">' . esc_html__( 'Check whether e-mails from this site arrive at all.', 'strona-dobra-kontrolki-bezpieczenstwa' ) . '</span></p></form>';

		echo '<p class="lampki-muted">' . esc_html( /* translators: %1$s: plugin version, %2$s: WP Activity Log version, %3$s: tested version, %4$s: date and time */ sprintf( __( 'Plugin %1$s · WP Activity Log %2$s (tested with %3$s) · as of %4$s', 'strona-dobra-kontrolki-bezpieczenstwa' ), self::VERSION, self::wsal_version(), self::TESTED_WSAL, self::fmt_time( $data['generated'] ) ) ) . '</p>';
		if ( $items ) {
			echo '<form method="post" action="' . esc_url( $post_url ) . '" id="lampki-bulk" class="lampki-bulk" hidden>';
			wp_nonce_field( 'kontrolki_review' );
			echo '<input type="hidden" name="action" value="kontrolki_review">';
			echo '<span class="lampki-bulk-count" aria-live="polite"></span>';
			echo '<button class="button button-primary">' . esc_html__( 'Mark selected as reviewed', 'strona-dobra-kontrolki-bezpieczenstwa' ) . '</button>';
			echo '<button type="button" class="button-link" data-lampki-pick-none>' . esc_html__( 'unselect all', 'strona-dobra-kontrolki-bezpieczenstwa' ) . '</button>';
			echo '</form>';
		}
		echo '</div>';
	}

	/** On the dashboard and on the plugin page – loaded early, so that nothing flickers. */
	public static function enqueue_assets( $hook ) {
		if ( ! current_user_can( self::CAP ) ) {
			return;
		}
		$screen = function_exists( 'get_current_screen' ) ? get_current_screen() : null;
		if ( 'index.php' === $hook || ( $screen && false !== strpos( (string) $screen->id, self::PAGE_SLUG ) ) ) {
			self::print_assets();
		}
	}

	/** Stylesheet and script from the assets folder (for other places where the widget appears – added in the footer). */
	private static function print_assets() {
		wp_enqueue_style( 'kontrolki-bezpieczenstwa', plugins_url( 'assets/kontrolki.css', __FILE__ ), array(), self::VERSION );
		wp_enqueue_script( 'kontrolki-bezpieczenstwa', plugins_url( 'assets/kontrolki.js', __FILE__ ), array( 'wp-i18n' ), self::VERSION, true );
		wp_set_script_translations( 'kontrolki-bezpieczenstwa', 'strona-dobra-kontrolki-bezpieczenstwa' );
	}

	public static function admin_notices() {
		global $pagenow;
		if ( current_user_can( self::CAP ) && 'plugins.php' === $pagenow ) {
			$other = self::other_copy();
			if ( '' !== $other ) {
				echo '<div class="notice notice-info"><p><strong>' . esc_html__( 'Security indicators:', 'strona-dobra-kontrolki-bezpieczenstwa' ) . '</strong> ' . wp_kses_post( /* translators: %1$s: folder name, %2$s: link to the Plugins page */ sprintf( esc_html__( 'there is also a second copy of this plugin on the site (folder %1$s), usually from before the name change. Settings, the “Reviewed” history and the monitor key are shared and will stay – you can safely deactivate and delete the old copy on the %2$s page.', 'strona-dobra-kontrolki-bezpieczenstwa' ), '<code>' . esc_html( dirname( $other ) ) . '</code>', '<a href="' . esc_url( admin_url( 'plugins.php' ) ) . '">' . esc_html__( 'Plugins', 'strona-dobra-kontrolki-bezpieczenstwa' ) . '</a>' ) ) . '</p></div>';
			}
		}
		$own_page = isset( $_GET['page'] ) && self::PAGE_SLUG === sanitize_key( wp_unslash( $_GET['page'] ) ); // phpcs:ignore WordPress.Security.NonceVerification
		if ( class_exists( 'WSAL_Lampki' ) && current_user_can( self::CAP ) && ( 'plugins.php' === $pagenow || $own_page ) ) {
			echo '<div class="notice notice-warning"><p><strong>' . esc_html__( 'Security indicators:', 'strona-dobra-kontrolki-bezpieczenstwa' ) . '</strong> ' . wp_kses_post( /* translators: %1$s: name of the old plugin, %2$s: link to the Plugins page */ sprintf( esc_html__( 'the previous version of this plugin (“%1$s”) is still active. Settings and the “Reviewed” history have already been moved – deactivate and delete it on the %2$s page. This notice will disappear by itself.', 'strona-dobra-kontrolki-bezpieczenstwa' ), 'Lampki bezpieczeństwa dla WP Activity Log', '<a href="' . esc_url( admin_url( 'plugins.php' ) ) . '">' . esc_html__( 'Plugins', 'strona-dobra-kontrolki-bezpieczenstwa' ) . '</a>' ) ) . '</p></div>';
		}
		if ( empty( $_GET['kontrolki_msg'] ) || ! current_user_can( self::CAP ) ) { // phpcs:ignore WordPress.Security.NonceVerification
			return;
		}
		$messages = array(
			'reviewed'    => array( 'success', __( 'Marked as reviewed.', 'strona-dobra-kontrolki-bezpieczenstwa' ) ),
			'reviewed_part' => array( 'warning', __( 'Marked as reviewed. Some lights changed or went off after the page was opened – they were not marked; check them again.', 'strona-dobra-kontrolki-bezpieczenstwa' ) ),
			'settings'    => array( 'success', __( 'Settings saved.', 'strona-dobra-kontrolki-bezpieczenstwa' ) ),
			'monitor_key' => array( 'success', __( 'New key ready. Copy the new address from the settings and paste it into the monitor – the old one no longer works.', 'strona-dobra-kontrolki-bezpieczenstwa' ) ),
			'version'     => array( 'success', __( 'Remembered that the lights work with this version of WP Activity Log.', 'strona-dobra-kontrolki-bezpieczenstwa' ) ),
			'mail_ok'     => array( 'success', __( 'The test e-mail was handed over for sending. Check your inbox (and the spam folder).', 'strona-dobra-kontrolki-bezpieczenstwa' ) ),
			'scanned'     => array( 'success', __( 'Database checked.', 'strona-dobra-kontrolki-bezpieczenstwa' ) ),
			'cert_ok'     => array( 'success', __( 'The connection with moje.cert.pl works – data fetched. The results are in the “CERT Polska” section below.', 'strona-dobra-kontrolki-bezpieczenstwa' ) ),
			'cert_bad'    => array( 'warning', __( 'Could not fetch data from moje.cert.pl. What went wrong – at the top of the page and in the “CERT Polska” section.', 'strona-dobra-kontrolki-bezpieczenstwa' ) ),
			'mail_bad'    => array( 'error', __( 'Could not send the test e-mail. Check the address in the settings or the mail configuration on the server (e.g. with an SMTP plugin).', 'strona-dobra-kontrolki-bezpieczenstwa' ) ),
		);
		$key = sanitize_key( wp_unslash( $_GET['kontrolki_msg'] ) ); // phpcs:ignore WordPress.Security.NonceVerification
		if ( isset( $messages[ $key ] ) ) {
			echo '<div class="notice notice-' . esc_attr( $messages[ $key ][0] ) . ' is-dismissible"><p>' . esc_html( $messages[ $key ][1] ) . '</p></div>';
		}
	}

	/* ---------------------------------------------------------------------
	 * Form actions
	 * ------------------------------------------------------------------- */

	private static function guard( $nonce_action ) {
		if ( ! current_user_can( self::CAP ) ) {
			wp_die( esc_html__( 'You do not have permission to do this.', 'strona-dobra-kontrolki-bezpieczenstwa' ), '', array( 'response' => 403 ) );
		}
		check_admin_referer( $nonce_action );
	}

	private static function back( $msg ) {
		$referer = wp_get_referer();
		wp_safe_redirect( add_query_arg( 'kontrolki_msg', $msg, $referer ? $referer : self::page_url() ) );
		exit;
	}

	/** The key under which "reviewed" is remembered. For failed logins – the IP address alone (new attempts turn the light on again). */
	private static function review_key( $key ) {
		if ( preg_match( '/^o:\d+$/', $key ) || preg_match( '/^newip\|\d+\|[^|]*$/', $key ) ) {
			return $key;
		}
		if ( preg_match( '/^(failw?)\|([^|]*)\|\d+$/', $key, $m ) ) {
			return $m[1] . '|' . $m[2];
		}
		return null;
	}

	/**
	 * Marks lights as reviewed. Only those the administrator saw (the keys come from the form) and that are still on now:
	 * a light that has changed or appeared since the page was opened stays on.
	 */
	public static function handle_review() {
		self::guard( 'kontrolki_review' );
		// phpcs:disable WordPress.Security.NonceVerification.Missing -- nonce checked in self::guard() above.
		$keys = isset( $_POST['keys'] ) ? array_slice( array_map( 'sanitize_text_field', (array) wp_unslash( $_POST['keys'] ) ), 0, 1000 ) : array();
		// phpcs:enable WordPress.Security.NonceVerification.Missing
		$current = array();
		foreach ( self::analyze( true )['items'] as $item ) {
			$current[ $item['key'] ] = $item;
		}
		$marked = 0;
		self::update_state(
			function ( $state ) use ( $keys, $current, &$marked ) {
				foreach ( array_unique( $keys ) as $key ) {
					if ( ! isset( $current[ $key ] ) ) {
						continue;
					}
					$item = $current[ $key ];
					// Items from the database check: the current state is remembered as the accepted baseline.
					if ( 0 === strpos( (string) $key, 'db|' ) ) {
						$state['db_accepted'][ $item['acc'] ] = array( 'fp' => $item['fp'], 'value' => $item['value'], 'time' => time() );
						++$marked;
						continue;
					}
					$review_key = self::review_key( (string) $key );
					if ( $review_key ) {
						$state['reviewed'][ $review_key ] = time();
						++$marked;
					}
				}
				return $state;
			}
		);
		delete_transient( self::CACHE_KEY );
		self::back( count( array_unique( $keys ) ) > $marked ? 'reviewed_part' : 'reviewed' );
	}

	public static function handle_settings() {
		self::guard( 'kontrolki_settings' );
		// phpcs:disable WordPress.Security.NonceVerification.Missing -- nonce checked in self::guard() above.
		$in    = wp_unslash( $_POST );
		// phpcs:enable WordPress.Security.NonceVerification.Missing
		$old   = self::settings();
		$mon   = empty( $in['monitor_on'] ) ? 0 : 1;
		$cert_on     = empty( $in['cert_on'] ) ? 0 : 1;
		$cert_domain = isset( $in['cert_domain'] ) ? self::clean_domain( $in['cert_domain'] ) : '';
		$cert_org    = isset( $in['cert_org'] ) ? self::clean_org( $in['cert_org'] ) : '';
		$clamp = function ( $name, $min, $max, $default ) use ( $in ) {
			return isset( $in[ $name ] ) && is_numeric( $in[ $name ] ) ? max( $min, min( $max, (int) $in[ $name ] ) ) : $default;
		};
		$d     = self::defaults();
		$email = isset( $in['email'] ) ? sanitize_email( $in['email'] ) : '';
		// Changing (or deleting) the notification address is a common step after taking over an administrator account –
		// the previous address gets a short notice, so that the change does not go unnoticed.
		$old_email = (string) $old['email'];
		if ( is_email( $old_email ) && strtolower( $old_email ) !== strtolower( $email ) ) {
			$site = wp_specialchars_decode( get_bloginfo( 'name' ), ENT_QUOTES );
			$user = wp_get_current_user();
			wp_mail(
				$old_email,
				/* translators: %s: site name */ sprintf( __( '[%s] Security indicators: the notification address was changed', 'strona-dobra-kontrolki-bezpieczenstwa' ), $site ),
				implode(
					"\n",
					array(
						/* translators: %1$s: user login, %2$s: date and time */ sprintf( __( 'The address for notifications from the Security indicators plugin was changed by %1$s on %2$s.', 'strona-dobra-kontrolki-bezpieczenstwa' ), $user && $user->exists() ? $user->user_login : '?', self::fmt_time( time() ) ),
						'' !== $email ? /* translators: %s: e-mail address */ sprintf( __( 'New address: %s', 'strona-dobra-kontrolki-bezpieczenstwa' ), $email ) : __( 'E-mail notifications were turned off.', 'strona-dobra-kontrolki-bezpieczenstwa' ),
						'',
						__( 'If it was not you or someone you trust, someone may have taken over an administrator account – check the site right away.', 'strona-dobra-kontrolki-bezpieczenstwa' ),
						self::page_url(),
					)
				)
			);
		}
		update_option(
			self::OPT_SETTINGS,
			array(
				'email'          => $email,
				'email_yellow'   => empty( $in['email_yellow'] ) ? 0 : 1,
				'email_details'  => empty( $in['email_details'] ) ? 0 : 1,
				'window_days'    => $clamp( 'window_days', 1, 30, $d['window_days'] ),
				'fail_yellow'    => $clamp( 'fail_yellow', 2, 100, $d['fail_yellow'] ),
				'fail_before_ok' => $clamp( 'fail_before_ok', 1, 50, $d['fail_before_ok'] ),
				'newip_days'     => $clamp( 'newip_days', 7, 365, $d['newip_days'] ),
				'monitor_on'     => $mon,
				// Off – the key is deleted; on again – a new one (an address that leaked earlier does not come back to life).
				'monitor_key'    => $mon ? ( ( empty( $old['monitor_on'] ) || '' === (string) $old['monitor_key'] ) ? self::new_monitor_key() : (string) $old['monitor_key'] ) : '',
				'cert_on'        => $cert_on,
				'cert_domain'    => $cert_domain,
				'cert_org'       => $cert_org,
			),
			false
		);
		delete_transient( self::CACHE_KEY );
		if ( ! $cert_on ) {
			// Turned off: the CERT data and its lights are forgotten.
			if ( ! empty( $old['cert_on'] ) || self::cert_data() ) {
				delete_option( self::OPT_CERT );
				self::forget_cert_marks();
				self::db_scan( true );
			}
			self::back( 'settings' );
		}
		if ( empty( $old['cert_on'] ) || $cert_domain !== (string) $old['cert_domain'] || $cert_org !== (string) $old['cert_org'] ) {
			if ( ! empty( $old['cert_on'] ) ) {
				self::forget_cert_marks(); // Another domain or organization – its reports have nothing to do with the old ones.
			}
			$result = self::cert_fetch();
			self::db_scan( true );
			self::back( empty( $result['error'] ) ? 'cert_ok' : 'cert_bad' );
		}
		self::back( 'settings' );
	}

	/** Forgets which CERT reports were marked as reviewed and e-mailed. */
	private static function forget_cert_marks() {
		self::update_state(
			function ( $state ) {
				foreach ( array_keys( (array) $state['db_accepted'] ) as $acc ) {
					if ( 0 === strpos( (string) $acc, 'cert|' ) || 0 === strpos( (string) $acc, 'cert_leak|' ) ) {
						unset( $state['db_accepted'][ $acc ] );
					}
				}
				foreach ( array_keys( (array) $state['emailed'] ) as $key ) {
					if ( 0 === strpos( (string) $key, 'db|cert|' ) || 0 === strpos( (string) $key, 'db|cert_leak|' ) ) {
						unset( $state['emailed'][ $key ] );
					}
				}
				return $state;
			}
		);
	}

	public static function handle_cert() {
		self::guard( 'kontrolki_cert' );
		$result = self::cert_fetch();
		self::db_scan( true );
		self::back( empty( $result['error'] ) ? 'cert_ok' : 'cert_bad' );
	}

	public static function handle_scan() {
		self::guard( 'kontrolki_scan' );
		self::db_scan( true );
		self::back( 'scanned' );
	}

	public static function handle_accept_version() {
		self::guard( 'kontrolki_accept_version' );
		self::update_state(
			function ( $state ) {
				$state['accepted_version'] = self::wsal_version();
				return $state;
			}
		);
		delete_transient( self::CACHE_KEY );
		self::back( 'version' );
	}

	public static function handle_test_email() {
		self::guard( 'kontrolki_test_email' );
		$to   = self::settings()['email'];
		$sent = is_email( $to ) && wp_mail(
			$to,
			/* translators: %s: site name */ sprintf( __( '[%s] Security indicators – test', 'strona-dobra-kontrolki-bezpieczenstwa' ), wp_specialchars_decode( get_bloginfo( 'name' ), ENT_QUOTES ) ),
			__( 'This is a test message from the Security indicators plugin.', 'strona-dobra-kontrolki-bezpieczenstwa' ) . "\n" . __( 'If you can see it, notifications about red lights will arrive too.', 'strona-dobra-kontrolki-bezpieczenstwa' ) . "\n\n" . self::page_url()
		);
		self::back( $sent ? 'mail_ok' : 'mail_bad' );
	}

	/* ---------------------------------------------------------------------
	 * Every hour: self-check + e-mail
	 * ------------------------------------------------------------------- */

	public static function cron() {
		self::update_state(
			function ( $state ) {
				$state['last_cron'] = time();
				return $state;
			}
		);
		self::cert_maybe_fetch();
		self::db_scan( true );
		$data     = self::analyze( true );
		$settings = self::settings();
		$state    = self::state();
		$now      = time();

		// A light counts as e-mailed at its level: when a yellow one turns red, the e-mail is sent again.
		$new_items = array();
		foreach ( $data['items'] as $item ) {
			if ( 'yellow' === $item['level'] && empty( $settings['email_yellow'] ) ) {
				continue;
			}
			// Entries from version 1.7 (without the level) still count – except failed logins, where yellow and red shared a key.
			$done = isset( $state['emailed'][ $item['key'] . '#' . $item['level'] ] )
				|| ( isset( $state['emailed'][ $item['key'] ] ) && 0 !== strpos( $item['key'], 'fail|' ) );
			if ( ! $done ) {
				$new_items[] = $item;
			}
		}

		$quiet      = array( 'cron', 'empty', 'scan_partial', 'log_partial' ); // Notes only – visible on the page, no e-mail.
		$new_health = array();
		foreach ( $data['health'] as $p ) {
			if ( in_array( $p[1], $quiet, true ) || 'info' === $p[0] ) {
				continue;
			}
			if ( isset( $state['health_emailed'][ $p[1] ] ) && $now - (int) $state['health_emailed'][ $p[1] ] < DAY_IN_SECONDS ) {
				continue;
			}
			$new_health[] = $p;
		}

		$to       = $settings['email'];
		$emailed  = array();
		$h_mailed = array();
		if ( is_email( $to ) && ( $new_items || $new_health ) ) {
			$has_red = false;
			foreach ( $new_items as $item ) {
				$has_red = $has_red || 'red' === $item['level'];
			}
			$details = ! empty( $settings['email_details'] );
			$site    = wp_specialchars_decode( get_bloginfo( 'name' ), ENT_QUOTES );
			$subject = $new_items
				? /* translators: %1$s: site name, %2$s: “Red light” or “Yellow light”, %3$d: number of lights */ sprintf( __( '[%1$s] %2$s: %3$d to check', 'strona-dobra-kontrolki-bezpieczenstwa' ), $site, $has_red ? __( 'Red light', 'strona-dobra-kontrolki-bezpieczenstwa' ) : __( 'Yellow light', 'strona-dobra-kontrolki-bezpieczenstwa' ), count( $new_items ) )
				: /* translators: %s: site name */ sprintf( __( '[%s] Security indicators need attention', 'strona-dobra-kontrolki-bezpieczenstwa' ), $site );

			$body    = array();
			$summary = self::summary( $data );
			$body[]  = /* translators: %s: one-sentence summary */ sprintf( __( 'In short: %s', 'strona-dobra-kontrolki-bezpieczenstwa' ), $summary['headline'][1] );
			$body[]  = '';
			foreach ( $new_health as $p ) {
				$body[] = ( 'red' === $p[0] ? __( 'PROBLEM WITH THE LIGHTS:', 'strona-dobra-kontrolki-bezpieczenstwa' ) : __( 'NOTE:', 'strona-dobra-kontrolki-bezpieczenstwa' ) ) . ' ' . $p[2];
			}
			if ( $new_health ) {
				$body[] = '';
			}
			foreach ( array_slice( $new_items, 0, self::MAX_IN_EMAIL ) as $item ) {
				if ( $details ) {
					$body[] = self::copy_text( $item );
					$body[] = '';
					$body[] = '----------';
				} else {
					// Briefly: what and when. Addresses, account names and code fragments only on the plugin page.
					$body[] = '• ' . self::level_name( $item['level'] ) . ': ' . $item['rule'];
					$body[] = '  ' . self::email_title( $item ) . ' (' . self::fmt_time( $item['time'] ) . ')';
				}
				$body[] = '';
			}
			if ( count( $new_items ) > self::MAX_IN_EMAIL ) {
				$body[] = /* translators: %d: number of lights */ sprintf( __( '…and %d more on the plugin page.', 'strona-dobra-kontrolki-bezpieczenstwa' ), count( $new_items ) - self::MAX_IN_EMAIL );
			}
			if ( $details ) {
				$body[] = __( 'All lights, in short:', 'strona-dobra-kontrolki-bezpieczenstwa' );
				$body[] = $summary['text'];
				$body[] = '';
			}
			$body[] = /* translators: %s: URL */ sprintf( __( 'Details and marking as reviewed: %s', 'strona-dobra-kontrolki-bezpieczenstwa' ), admin_url( 'options-general.php?page=' . self::PAGE_SLUG ) );
			if ( ! $details ) {
				$body[] = __( 'The e-mail deliberately contains no details (IP addresses, account names, code fragments). They can be turned on in the plugin settings.', 'strona-dobra-kontrolki-bezpieczenstwa' );
			}

			if ( wp_mail( $to, $subject, implode( "\n", $body ) ) ) {
				foreach ( $new_items as $item ) {
					$emailed[ $item['key'] . '#' . $item['level'] ] = $now;
				}
				foreach ( $new_health as $p ) {
					$h_mailed[ $p[1] ] = $now;
				}
			}
		}

		// Saved on a fresh copy of the state (see update_state()); very old entries are forgotten.
		self::update_state(
			function ( $state ) use ( $emailed, $h_mailed, $now ) {
				$state['emailed']        = array_merge( (array) $state['emailed'], $emailed );
				$state['health_emailed'] = array_merge( (array) $state['health_emailed'], $h_mailed );
				$state['last_cron']      = $now;
				foreach ( array( 'emailed' => 60, 'health_emailed' => 60, 'reviewed' => 400 ) as $bucket => $days ) {
					foreach ( (array) $state[ $bucket ] as $key => $ts ) {
						if ( $now - (int) $ts > $days * DAY_IN_SECONDS ) {
							unset( $state[ $bucket ][ $key ] );
						}
					}
				}
				return $state;
			}
		);
	}

	/** The title of a light for a brief e-mail – without logins, e-mail and IP addresses that some titles contain. */
	private static function email_title( array $item ) {
		$check = isset( $item['check'] ) ? (string) $item['check'] : '';
		$key = (string) $item['key'];
		if ( in_array( $check, array( 'admin', 'hidden_admin', 'direct_cap', 'userpat', 'apppass', 'apppass_admin', 'wf_login', 'comment' ), true ) || 0 === strpos( $key, 'fail' ) || 0 === strpos( $key, 'newip|' ) ) {
			return __( 'details on the plugin page', 'strona-dobra-kontrolki-bezpieczenstwa' );
		}
		return self::clip( (string) $item['title'], 120 );
	}
}

Kontrolki_Bezpieczenstwa::init();
register_activation_hook( __FILE__, array( 'Kontrolki_Bezpieczenstwa', 'activate' ) );
register_deactivation_hook( __FILE__, array( 'Kontrolki_Bezpieczenstwa', 'deactivate' ) );
register_uninstall_hook( __FILE__, array( 'Kontrolki_Bezpieczenstwa', 'uninstall' ) );
