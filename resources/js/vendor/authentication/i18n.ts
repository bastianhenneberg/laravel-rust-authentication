import { usePage } from '@inertiajs/react';
import { useMemo } from 'react';

import { toasts } from './toasts';

type Translations = { [key: string]: string | Translations };

// The package's own wording. An application overrides any of it under the same key in the translations it shares with
// every page, such as `translations.authentication.login.title`.
const en = {
    ...toasts.en,
    'authentication.login.title': 'Sign in',
    'authentication.login.description': 'Enter your email address and your password.',
    'authentication.login.email': 'Email address',
    'authentication.login.password': 'Password',
    'authentication.login.remember': 'Stay signed in on this browser for 30 days',
    'authentication.login.submit': 'Sign in',
    'authentication.login.forgot': 'Forgot your password?',
    'authentication.login.no_account': 'No account yet?',
    'authentication.login.register': 'Sign up',
    'authentication.login.magic_link': 'Sign in with a link by mail instead',
    'authentication.magic_link.title': 'Sign in with a link',
    'authentication.magic_link.description':
        'Enter your email address. We send you a link that signs you in on this browser, without your password.',
    'authentication.magic_link.email': 'Email address',
    'authentication.magic_link.submit': 'Send the link',
    'authentication.magic_link.back': 'Back to sign in',
    'authentication.magic_link.redeem_title': 'Sign in with your link',
    'authentication.magic_link.redeem_description':
        'The link works once. If you set up a second factor, your code comes next.',
    'authentication.magic_link.redeem': 'Sign in',
    'authentication.magic_link.code_title': 'Check your mail',
    'authentication.magic_link.code_description':
        'If an account has this address, we sent it a link. Open it on this device, or type the code from the mail here.',
    'authentication.magic_link.code': 'Code from the mail',
    'authentication.magic_link.code_submit': 'Sign in with the code',
    'authentication.magic_link.submit_again': 'Send a new link',
    'authentication.login.deactivated':
        'This account is deactivated, so it was signed out. Ask whoever looks after this application.',
    'authentication.login.known_password':
        'Your password appeared in a data breach, so you were signed out. We mailed you a link to choose a new one.',
    'authentication.challenge.title': 'Two-factor sign-in',
    'authentication.challenge.description': 'Enter the code your authenticator app shows.',
    'authentication.challenge.recovery_description': 'Enter one of your recovery codes.',
    'authentication.challenge.code': 'Code',
    'authentication.challenge.recovery_code': 'Recovery code',
    'authentication.challenge.submit': 'Continue',
    'authentication.challenge.use_recovery': 'Use a recovery code',
    'authentication.challenge.use_app': 'Use the authenticator app',
    'authentication.challenge.cancel': 'Start over',
    'authentication.forgot.title': 'Forgot your password',
    'authentication.forgot.description': 'Enter your email address. We send you a link to choose a new password.',
    'authentication.forgot.email': 'Email address',
    'authentication.forgot.submit': 'Send the link',
    'authentication.forgot.back': 'Back to sign in',
    'authentication.reset.title': 'Choose a new password',
    'authentication.reset.for': 'For :email',
    'authentication.reset.missing': 'This link is incomplete. Open it again from the mail, or ask for a new one.',
    'authentication.reset.password': 'New password',
    'authentication.reset.confirmation': 'Repeat the new password',
    'authentication.reset.submit': 'Save the password',
    'authentication.reset.again': 'Ask for a new link',
    'authentication.reset.first_title': 'Set your password',
    'authentication.reset.first_password': 'Password',
    'authentication.reset.first_confirmation': 'Repeat the password',
    'authentication.register.title': 'Sign up',
    'authentication.register.description': 'We send you a link that confirms your address.',
    'authentication.register.name': 'Name',
    'authentication.register.email': 'Email address',
    'authentication.register.password': 'Password',
    'authentication.register.confirmation': 'Repeat the password',
    'authentication.register.submit': 'Sign up',
    'authentication.register.have_account': 'Already have an account?',
    'authentication.register.login': 'Sign in',
    'authentication.password_hint': 'At least 15 characters. A sentence you can remember works well.',
    'authentication.confirm_registration.title': 'Confirm the sign-up',
    'authentication.confirm_registration.description': 'Enter the password you chose when signing up.',
    'authentication.confirm_registration.missing':
        'This link is incomplete. Open it again from the mail, or sign up again.',
    'authentication.confirm_registration.password': 'Password',
    'authentication.confirm_registration.submit': 'Confirm',
    'authentication.confirm_registration.again': 'Sign up again',
    'authentication.new_code.title': 'Your new recovery code',
    'authentication.new_code.description':
        'You signed in with a recovery code, so it no longer works. This one takes its place, and it is shown only now.',
    'authentication.new_code.continue': 'I keep it safe. Continue',
    'authentication.first_codes.title': 'Your recovery codes',
    'authentication.first_codes.description':
        'Sign-in has moved, and recovery codes from before no longer work. Keep these eight somewhere safe: each signs you in once if you lose your authenticator app. They are shown only now.',
    'authentication.first_codes.continue': 'I keep them safe. Continue',
    'authentication.codes.copy': 'Copy',
    'authentication.codes.copied': 'Copied',
    'authentication.security.title': 'Security',
    'authentication.security.description': 'How you sign in, and the browsers you are signed in on.',
    'authentication.security.ends_agent_access': 'It also ends any tokens and connected agents you have.',
    'authentication.security.new_recovery_code': 'Your recovery code was used up. This new one takes its place:',
    'authentication.confirm.title': 'Confirm it’s you',
    'authentication.confirm.description': 'Changes on this page ask for your password first. It counts for 15 minutes.',
    'authentication.confirm.description_with_code':
        'Changes on this page ask for your password and a code from your app first. It counts for 15 minutes.',
    'authentication.confirm.password': 'Your password',
    'authentication.confirm.code': 'Code from your app, or a recovery code',
    'authentication.confirm.submit': 'Confirm',
    'authentication.confirm.confirmed': 'Confirmed. Changes need no password for 15 minutes.',
    'authentication.confirm.confirmed_with_code': 'Confirmed. Changes need neither password nor code for 15 minutes.',
    'authentication.password.title': 'Password',
    'authentication.password.description': 'A new password signs you out of every other browser.',
    'authentication.password.new': 'New password',
    'authentication.password.confirmation': 'Repeat the new password',
    'authentication.password.submit': 'Save the password',
    'authentication.two_factor.title': 'Two-factor sign-in',
    'authentication.two_factor.description':
        'Signing in asks for a code from your authenticator app besides your password.',
    'authentication.two_factor.on': 'On',
    'authentication.two_factor.off': 'Off',
    'authentication.two_factor.pending': 'Waits for the first code',
    'authentication.two_factor.required': 'This account has to sign in with a second factor.',
    'authentication.two_factor.spent':
        'Too many wrong codes from new devices locked the app for them. Set it up again.',
    'authentication.two_factor.start': 'Set up',
    'authentication.two_factor.restart': 'Set up again',
    'authentication.two_factor.scan': 'Scan the QR code with your authenticator app, or type the key.',
    'authentication.two_factor.qr': 'QR code for your authenticator app',
    'authentication.two_factor.key': 'Key',
    'authentication.two_factor.open_in_app': 'Open in an app on this device',
    'authentication.two_factor.code': 'Code from the app',
    'authentication.two_factor.enable': 'Switch on',
    'authentication.two_factor.disable': 'Switch off',
    'authentication.two_factor.codes_left_one': '1 recovery code left',
    'authentication.two_factor.codes_left_other': ':count recovery codes left',
    'authentication.two_factor.regenerate': 'New recovery codes',
    'authentication.two_factor.new_codes': 'Your recovery codes',
    'authentication.two_factor.new_codes_hint':
        'Keep them somewhere safe. Each one signs in once when your phone is gone. They are shown only now.',
    'authentication.devices.title': 'Browsers',
    'authentication.devices.description': 'Where you are signed in now, and where you stay signed in.',
    'authentication.devices.signed_in': 'Signed in now',
    'authentication.devices.remembered': 'Stay signed in',
    'authentication.devices.this_browser': 'This browser',
    'authentication.devices.last_active': 'Last active :when',
    'authentication.devices.until': 'Until :when',
    'authentication.devices.end': 'Sign out',
    'authentication.devices.forget': 'End',
    'authentication.devices.end_others': 'Sign out everywhere else',
    'authentication.devices.end_agent_access': 'Also end agent access',
    'authentication.devices.end_agent_access_description':
        'Agents and scripts you let in with a token or a connection stop and must be let in again.',
    'authentication.devices.none': 'None.',
    'authentication.log.title': 'Security log',
    'authentication.log.description': 'What happened to your sign-in in the last 90 days.',
    'authentication.log.everyone': 'What happened to every account’s sign-in in the last 90 days.',
    'authentication.log.account': 'Security log of :account',
    'authentication.log.of_account': 'What happened to this account’s sign-in in the last 90 days.',
    'authentication.log.open': 'Open the security log',
    'authentication.log.when': 'When',
    'authentication.log.what': 'What',
    'authentication.log.user': 'Account',
    'authentication.log.browser': 'Browser',
    'authentication.log.ip': 'IP address',
    'authentication.log.empty': 'Nothing happened yet.',
    'authentication.log.by_someone_else': 'by an administrator',
    'authentication.kinds.signed_in': 'Signed in',
    'authentication.kinds.sign_in_failed': 'Wrong password',
    'authentication.kinds.locked_out': 'New devices locked out',
    'authentication.kinds.signed_out': 'Signed out',
    'authentication.kinds.sessions_ended': 'Sessions ended',
    'authentication.kinds.revoked': 'Account shut',
    'authentication.kinds.breach_check_failed': 'Password not checked against breaches',
    'authentication.kinds.known_password': 'Sign-in with a known password',
    'authentication.kinds.sign_in_refused': 'Sign-in refused',
    'authentication.kinds.device_forgotten': 'Device counts as new',
    'authentication.kinds.password_reset': 'Password reset',
    'authentication.kinds.password_changed': 'Password changed',
    'authentication.kinds.registered': 'Account made',
    'authentication.kinds.two_factor_enabled': 'Two-factor sign-in on',
    'authentication.kinds.two_factor_disabled': 'Two-factor sign-in off',
    'authentication.kinds.two_factor_reset': 'Two-factor sign-in reset',
    'authentication.kinds.recovery_codes_regenerated': 'New recovery codes',
    'authentication.kinds.recovery_code_used': 'Recovery code used',
    'authentication.kinds.second_factor_failed': 'Wrong code',
    'authentication.kinds.second_factor_spent': 'Second factor used up',
    'authentication.kinds.remembered': 'Signed in by staying signed in',
    'authentication.kinds.remember_cookie_stolen': 'Stolen browser cookie ended',
    'authentication.kinds.devices_ended': 'Browsers signed out',
    'authentication.kinds.setting_loosened': 'Sign-in setting opened',
    'authentication.kinds.first_password_link_sent': 'Link to the first password sent',
    'authentication.kinds.first_password_link_made': 'Link to the first password made at the console',
    'authentication.kinds.address_changed': 'Address changed',
    'authentication.kinds.address_confirmed': 'New address confirmed with a link',
    'authentication.kinds.magic_link_sent': 'Link to sign in sent',
    'authentication.kinds.magic_link_used': 'Signed in with a link from the mail',
    'authentication.kinds.magic_code_used': 'Signed in with the code from the mail',
    'authentication.kinds.magic_code_failed': 'Wrong code from the mail',
    'authentication.kinds.magic_codes_stopped': 'Codes from the mail stopped after 100 wrong ones',
    'authentication.settings.title': 'Sign-in',
    'authentication.settings.description': 'How people sign in to this installation.',
    'authentication.settings.accounts': 'Accounts',
    'authentication.settings.accounts_hint': 'Who may make an account, and how a forgotten password comes back.',
    'authentication.settings.mail_missing':
        'Mail doesn’t go out yet, so registering and resetting a password are off whatever is switched here. They come on once mail works.',
    'authentication.settings.registration': 'Anyone may sign up',
    'authentication.settings.email_verification': 'New accounts confirm their address',
    'authentication.settings.password_reset': 'A forgotten password can be reset by mail',
    'authentication.settings.two_factor': 'Second factor',
    'authentication.settings.two_factor_hint':
        'Who signs in with a code from an authenticator app besides the password.',
    'authentication.settings.two_factor_hint_passkeys':
        'Who signs in with a code from an authenticator app besides the password. Where passkeys are on, a passkey counts as the second factor too.',
    'authentication.settings.two_factor_off': 'Nobody can set one up; those set up keep counting',
    'authentication.settings.two_factor_optional': 'Everyone may set one up',
    'authentication.settings.two_factor_required': 'Everyone must set one up',
    'authentication.settings.managers': 'Those who manage accounts need one',
    'authentication.settings.notices': 'Notices',
    'authentication.settings.notices_hint': 'What owners hear of by mail.',
    'authentication.settings.new_device_mail': 'A sign-in on a new device',
    'authentication.settings.opens':
        'Opening a setting asks for your password and goes into your security log: no longer requiring a second factor of everyone or of those who manage accounts, or switching it off.',
    'authentication.settings.changed_meanwhile':
        'Someone else changed this setting meanwhile. It now shows what they chose.',
    'authentication.settings.save': 'Save',
    'authentication.login.passkey': 'Sign in with a passkey',
    'authentication.login.or': 'or',
    'authentication.challenge.passkey': 'Use a passkey',
    'authentication.challenge.passkey_description':
        'Confirm with one of your passkeys, or enter one of your recovery codes.',
    'authentication.passkeys.title': 'Passkeys',
    'authentication.passkeys.description':
        'Sign in with your fingerprint, face or device PIN instead of a password. A passkey works only on this site, so a fake page gets nothing from it. Removing one signs you out of every other browser.',
    'authentication.passkeys.none': 'No passkey yet.',
    'authentication.passkeys.added': 'Added :when',
    'authentication.passkeys.used': 'Last used :when',
    'authentication.passkeys.never_used': 'Not used yet',
    'authentication.passkeys.synced': 'Synced',
    'authentication.passkeys.name': 'Name',
    'authentication.passkeys.name_hint': 'So you recognize it later, such as “iPhone” or “Work laptop”.',
    'authentication.passkeys.add': 'Add a passkey',
    'authentication.passkeys.rename': 'Rename',
    'authentication.passkeys.save': 'Save',
    'authentication.passkeys.cancel': 'Cancel',
    'authentication.passkeys.remove': 'Remove',
    'authentication.passkeys.full': 'This account has 20 passkeys, the most it may have. Remove one to add another.',
    'authentication.passkeys.off': 'Adding passkeys is switched off. Those you have keep working.',
    'authentication.passkeys.unsupported': 'This browser can’t make passkeys.',
    'authentication.passkeys.last_one': 'This account has to sign in with a second factor, so its last passkey stays.',
    'authentication.passkeys.canceled':
        'No passkey was used: canceled, timed out, or none for this site on the device.',
    'authentication.passkeys.failed': 'The passkey didn’t work. Try again.',
    'authentication.passkeys.codes_hint': 'Recovery codes sign in when no device with your passkeys is at hand.',
    'authentication.passkeys.new_codes_hint': 'Keep them safe: each works once, and they are shown only now.',
    'authentication.confirm.passkey': 'Confirm with a passkey',
    'authentication.confirm.description_with_passkey':
        'Changes on this page ask you to confirm first: with a passkey, or your password and a code. It counts for 15 minutes.',
    'authentication.kinds.passkey_added': 'Passkey added',
    'authentication.kinds.passkey_renamed': 'Passkey renamed',
    'authentication.kinds.passkey_removed': 'Passkey removed',
    'authentication.kinds.passkey_clone_suspected': 'Passkey may have been copied',
    'authentication.settings.passkeys': 'Passkeys',
    'authentication.settings.passkeys_hint':
        'Sign-in without a password, with a fingerprint, face or device PIN. A passkey counts as both factors.',
    'authentication.settings.passkeys_on': 'Everyone may add passkeys and sign in with them',
    'authentication.settings.passkeys_unavailable':
        'Passkeys need APP_URL on HTTPS with a domain name, or on localhost while developing.',
    'authentication.settings.magic_link': 'Link by mail',
    'authentication.settings.magic_link_hint':
        'A link and a code by mail that take the password’s place. They prove the mailbox, not a second factor.',
    'authentication.settings.magic_link_off': 'Nobody signs in with a link',
    'authentication.settings.magic_link_with_second_factor':
        'Accounts with a second factor, which is still asked for after the link',
    'authentication.settings.magic_link_everyone':
        'Every account; for one without a second factor the mailbox alone then signs in',
    'authentication.settings.magic_link_minutes': 'Minutes a link works, 5 to 15',
    'authentication.settings.magic_link_opens':
        'Links for every account, and more than 10 minutes, ask for your password and go into your security log.',
    'authentication.settings.magic_link_mail_missing': 'Links go out only once mail works.',
    'authentication.login.provider': 'Continue with :provider',
    'authentication.register_social.title': 'Create an account?',
    'authentication.register_social.description': 'Your :provider account isn’t linked to an account here yet.',
    'authentication.register_social.email_hint': 'The address :provider confirmed. Your account here gets it.',
    'authentication.register_social.submit': 'Create the account',
    'authentication.register_social.code_hint':
        'We sent a code to this address: that it is yours now, :provider can’t tell. It works for 10 minutes.',
    'authentication.register_social.code_again': 'Send a new code',
    'authentication.register_social.have_account':
        'Already have an account here? Sign in, then link :provider under Security.',
    'authentication.register_social.login': 'Back to sign in',
    'authentication.confirm.description_provider':
        'Changes on this page ask you to sign in at a linked provider again first. It counts for 15 minutes.',
    'authentication.confirm.description_provider_with_code':
        'Changes on this page ask you to sign in at a linked provider again first, and then for a code from your app. It counts for 15 minutes.',
    'authentication.confirm.description_provider_or_passkey':
        'Changes on this page ask you to confirm first: with a passkey, or at a linked provider and with a code. It counts for 15 minutes.',
    'authentication.confirm.description_only_passkey':
        'Changes on this page ask you to confirm first with a passkey. It counts for 15 minutes.',
    'authentication.confirm.description_no_way':
        'This account has no password, and none of its providers signs in here now. Sign out and choose a password with “Forgot your password?”, or ask whoever looks after this application.',
    'authentication.confirm.description_code_left':
        'Your provider confirmed you. Now enter a code from your app, or a recovery code.',
    'authentication.confirm.provider': 'Confirm with :provider',
    'authentication.confirm.confirmed_without_password': 'Confirmed. Changes ask for nothing more for 15 minutes.',
    'authentication.password.description_none':
        'This account has no password. With one you can sign in without a provider, too. Setting it signs you out of every other browser.',
    'authentication.identities.title': 'Linked accounts',
    'authentication.identities.description':
        'Accounts elsewhere that sign in to this one. Linking and unlinking go into your security log, and you get a mail. Unlinking signs you out of every other browser.',
    'authentication.identities.none': 'No account linked yet.',
    'authentication.identities.link': 'Link :provider',
    'authentication.identities.unlink': 'Unlink',
    'authentication.identities.unlink_named': 'Unlink :provider :account',
    'authentication.identities.linked': 'Linked :when',
    'authentication.identities.used': 'Last used :when',
    'authentication.identities.never_used': 'Not used yet',
    'authentication.identities.switched_off': 'Switched off',
    'authentication.identities.full':
        'This account has 10 linked accounts, the most it may have. Unlink one to link another.',
    'authentication.identities.off': 'Linking accounts is switched off.',
    'authentication.kinds.identity_linked': 'Account at a provider linked',
    'authentication.kinds.identity_unlinked': 'Account at a provider unlinked',
    'authentication.kinds.identity_used': 'Signed in with a linked account',
    'authentication.settings.social': 'Accounts elsewhere',
    'authentication.settings.social_hint':
        'Whether people sign in with an account at a provider, once they linked it to theirs here. While anyone may sign up, someone new gets an account that way, too.',
    'authentication.settings.social_off': 'Nobody signs in with it',
    'authentication.settings.social_with_second_factor':
        'It takes the password’s place; an account’s second factor is still asked for',
    'authentication.settings.social_trusted': 'It is trusted: an account’s second factor isn’t asked for',
    'authentication.settings.social_unavailable':
        'It can’t work here: its client ID or secret is missing, or the session cookie is set to strict.',
    'authentication.settings.social_opens':
        'Switching one on and trusting it ask for your password and go into your security log.',
    'authentication.settings.social_none':
        'No provider has a client ID and secret yet. Once the server has them, it shows up here.',
} as const;

/** A text of the package, such as `authentication.login.title`. */
export type MessageKey = keyof typeof en;

const de: Record<MessageKey, string> = {
    ...toasts.de,
    'authentication.login.title': 'Anmelden',
    'authentication.login.description': 'Gib deine E-Mail-Adresse und dein Passwort ein.',
    'authentication.login.email': 'E-Mail-Adresse',
    'authentication.login.password': 'Passwort',
    'authentication.login.remember': 'In diesem Browser 30 Tage angemeldet bleiben',
    'authentication.login.submit': 'Anmelden',
    'authentication.login.forgot': 'Passwort vergessen?',
    'authentication.login.no_account': 'Noch kein Konto?',
    'authentication.login.register': 'Registrieren',
    'authentication.login.magic_link': 'Stattdessen mit einem Link per Mail anmelden',
    'authentication.magic_link.title': 'Mit einem Link anmelden',
    'authentication.magic_link.description':
        'Gib deine E-Mail-Adresse ein. Wir schicken dir einen Link, der dich in diesem Browser anmeldet, ohne Passwort.',
    'authentication.magic_link.email': 'E-Mail-Adresse',
    'authentication.magic_link.submit': 'Link schicken',
    'authentication.magic_link.back': 'Zurück zur Anmeldung',
    'authentication.magic_link.redeem_title': 'Mit deinem Link anmelden',
    'authentication.magic_link.redeem_description':
        'Der Link gilt einmal. Hast du einen zweiten Faktor eingerichtet, kommt danach dein Code.',
    'authentication.magic_link.redeem': 'Anmelden',
    'authentication.magic_link.code_title': 'Schau in dein Postfach',
    'authentication.magic_link.code_description':
        'Gehört die Adresse zu einem Konto, haben wir ihm einen Link geschickt. Öffne ihn auf diesem Gerät oder gib hier den Code aus der Mail ein.',
    'authentication.magic_link.code': 'Code aus der Mail',
    'authentication.magic_link.code_submit': 'Mit dem Code anmelden',
    'authentication.magic_link.submit_again': 'Neuen Link schicken',
    'authentication.login.deactivated':
        'Dieses Konto ist deaktiviert und wurde darum abgemeldet. Wende dich an die Verwaltung dieser Anwendung.',
    'authentication.login.known_password':
        'Dein Passwort stand in einem Datenleck, darum wurdest du abgemeldet. Wir haben dir einen Link geschickt, mit dem du ein neues wählst.',
    'authentication.challenge.title': 'Zwei-Faktor-Anmeldung',
    'authentication.challenge.description': 'Gib den Code ein, den deine Authenticator-App zeigt.',
    'authentication.challenge.recovery_description': 'Gib einen deiner Ersatzcodes ein.',
    'authentication.challenge.code': 'Code',
    'authentication.challenge.recovery_code': 'Ersatzcode',
    'authentication.challenge.submit': 'Weiter',
    'authentication.challenge.use_recovery': 'Ersatzcode verwenden',
    'authentication.challenge.use_app': 'Authenticator-App verwenden',
    'authentication.challenge.cancel': 'Neu anfangen',
    'authentication.forgot.title': 'Passwort vergessen',
    'authentication.forgot.description':
        'Gib deine E-Mail-Adresse ein. Wir schicken dir einen Link, mit dem du ein neues Passwort wählst.',
    'authentication.forgot.email': 'E-Mail-Adresse',
    'authentication.forgot.submit': 'Link schicken',
    'authentication.forgot.back': 'Zurück zur Anmeldung',
    'authentication.reset.title': 'Neues Passwort wählen',
    'authentication.reset.for': 'Für :email',
    'authentication.reset.missing':
        'Dieser Link ist unvollständig. Öffne ihn noch einmal aus der Mail oder fordere einen neuen an.',
    'authentication.reset.password': 'Neues Passwort',
    'authentication.reset.confirmation': 'Neues Passwort wiederholen',
    'authentication.reset.submit': 'Passwort speichern',
    'authentication.reset.again': 'Neuen Link anfordern',
    'authentication.reset.first_title': 'Passwort festlegen',
    'authentication.reset.first_password': 'Passwort',
    'authentication.reset.first_confirmation': 'Passwort wiederholen',
    'authentication.register.title': 'Registrieren',
    'authentication.register.description': 'Wir schicken dir einen Link, der deine Adresse bestätigt.',
    'authentication.register.name': 'Name',
    'authentication.register.email': 'E-Mail-Adresse',
    'authentication.register.password': 'Passwort',
    'authentication.register.confirmation': 'Passwort wiederholen',
    'authentication.register.submit': 'Registrieren',
    'authentication.register.have_account': 'Schon ein Konto?',
    'authentication.register.login': 'Anmelden',
    'authentication.password_hint': 'Mindestens 15 Zeichen. Ein Satz, den du dir merken kannst, eignet sich gut.',
    'authentication.confirm_registration.title': 'Registrierung bestätigen',
    'authentication.confirm_registration.description':
        'Gib das Passwort ein, das du bei der Registrierung gewählt hast.',
    'authentication.confirm_registration.missing':
        'Dieser Link ist unvollständig. Öffne ihn noch einmal aus der Mail oder registriere dich neu.',
    'authentication.confirm_registration.password': 'Passwort',
    'authentication.confirm_registration.submit': 'Bestätigen',
    'authentication.confirm_registration.again': 'Neu registrieren',
    'authentication.new_code.title': 'Dein neuer Ersatzcode',
    'authentication.new_code.description':
        'Du hast dich mit einem Ersatzcode angemeldet, darum gilt er nicht mehr. Dieser tritt an seine Stelle und wird nur jetzt gezeigt.',
    'authentication.new_code.continue': 'Ich bewahre ihn sicher auf. Weiter',
    'authentication.first_codes.title': 'Deine Ersatzcodes',
    'authentication.first_codes.description':
        'Die Anmeldung ist umgezogen, Ersatzcodes von früher gelten nicht mehr. Bewahre diese acht sicher auf: Jeder meldet dich einmal an, falls du deine Authenticator-App verlierst. Sie werden nur jetzt gezeigt.',
    'authentication.first_codes.continue': 'Ich bewahre sie sicher auf. Weiter',
    'authentication.codes.copy': 'Kopieren',
    'authentication.codes.copied': 'Kopiert',
    'authentication.security.title': 'Sicherheit',
    'authentication.security.description': 'Wie du dich anmeldest und in welchen Browsern du angemeldet bist.',
    'authentication.security.ends_agent_access': 'Hast du Tokens oder verbundene Agenten, enden auch sie.',
    'authentication.security.new_recovery_code': 'Dein Ersatzcode ist verbraucht. Dieser neue tritt an seine Stelle:',
    'authentication.confirm.title': 'Bestätige, dass du es bist',
    'authentication.confirm.description':
        'Änderungen auf dieser Seite fragen zuerst nach deinem Passwort. Das gilt 15 Minuten.',
    'authentication.confirm.description_with_code':
        'Änderungen auf dieser Seite fragen zuerst nach deinem Passwort und einem Code aus deiner App. Das gilt 15 Minuten.',
    'authentication.confirm.password': 'Dein Passwort',
    'authentication.confirm.code': 'Code aus deiner App oder ein Ersatzcode',
    'authentication.confirm.submit': 'Bestätigen',
    'authentication.confirm.confirmed': 'Bestätigt. 15 Minuten lang brauchen Änderungen kein Passwort.',
    'authentication.confirm.confirmed_with_code':
        'Bestätigt. 15 Minuten lang brauchen Änderungen weder Passwort noch Code.',
    'authentication.password.title': 'Passwort',
    'authentication.password.description': 'Ein neues Passwort meldet dich in allen anderen Browsern ab.',
    'authentication.password.new': 'Neues Passwort',
    'authentication.password.confirmation': 'Neues Passwort wiederholen',
    'authentication.password.submit': 'Passwort speichern',
    'authentication.two_factor.title': 'Zwei-Faktor-Anmeldung',
    'authentication.two_factor.description':
        'Die Anmeldung fragt neben dem Passwort nach einem Code aus deiner Authenticator-App.',
    'authentication.two_factor.on': 'An',
    'authentication.two_factor.off': 'Aus',
    'authentication.two_factor.pending': 'Wartet auf den ersten Code',
    'authentication.two_factor.required': 'Dieses Konto muss sich mit einem zweiten Faktor anmelden.',
    'authentication.two_factor.spent':
        'Zu viele falsche Codes von neuen Geräten haben die App für sie gesperrt. Richte sie neu ein.',
    'authentication.two_factor.start': 'Einrichten',
    'authentication.two_factor.restart': 'Neu einrichten',
    'authentication.two_factor.scan': 'Scanne den QR-Code mit deiner Authenticator-App oder tippe den Schlüssel ab.',
    'authentication.two_factor.qr': 'QR-Code für deine Authenticator-App',
    'authentication.two_factor.key': 'Schlüssel',
    'authentication.two_factor.open_in_app': 'In einer App auf diesem Gerät öffnen',
    'authentication.two_factor.code': 'Code aus der App',
    'authentication.two_factor.enable': 'Einschalten',
    'authentication.two_factor.disable': 'Ausschalten',
    'authentication.two_factor.codes_left_one': 'Noch 1 Ersatzcode',
    'authentication.two_factor.codes_left_other': 'Noch :count Ersatzcodes',
    'authentication.two_factor.regenerate': 'Neue Ersatzcodes',
    'authentication.two_factor.new_codes': 'Deine Ersatzcodes',
    'authentication.two_factor.new_codes_hint':
        'Bewahre sie sicher auf. Jeder meldet dich einmal an, wenn dein Telefon weg ist. Sie werden nur jetzt gezeigt.',
    'authentication.devices.title': 'Browser',
    'authentication.devices.description': 'Wo du jetzt angemeldet bist und wo du angemeldet bleibst.',
    'authentication.devices.signed_in': 'Jetzt angemeldet',
    'authentication.devices.remembered': 'Bleiben angemeldet',
    'authentication.devices.this_browser': 'Dieser Browser',
    'authentication.devices.last_active': 'Zuletzt aktiv :when',
    'authentication.devices.until': 'Bis :when',
    'authentication.devices.end': 'Abmelden',
    'authentication.devices.forget': 'Beenden',
    'authentication.devices.end_others': 'Überall sonst abmelden',
    'authentication.devices.end_agent_access': 'Auch Agenten-Zugänge beenden',
    'authentication.devices.end_agent_access_description':
        'Agenten und Skripte, denen du mit einem Token oder einer Verbindung Zugang gegeben hast, hören auf und brauchen ihn neu.',
    'authentication.devices.none': 'Keine.',
    'authentication.log.title': 'Sicherheitsprotokoll',
    'authentication.log.description': 'Was in den letzten 90 Tagen mit deiner Anmeldung geschah.',
    'authentication.log.everyone': 'Was in den letzten 90 Tagen mit der Anmeldung aller Konten geschah.',
    'authentication.log.account': 'Sicherheitsprotokoll von :account',
    'authentication.log.of_account': 'Was in den letzten 90 Tagen mit der Anmeldung dieses Kontos geschah.',
    'authentication.log.open': 'Sicherheitsprotokoll öffnen',
    'authentication.log.when': 'Wann',
    'authentication.log.what': 'Was',
    'authentication.log.user': 'Konto',
    'authentication.log.browser': 'Browser',
    'authentication.log.ip': 'IP-Adresse',
    'authentication.log.empty': 'Noch nichts geschehen.',
    'authentication.log.by_someone_else': 'durch einen Administrator',
    'authentication.kinds.signed_in': 'Angemeldet',
    'authentication.kinds.sign_in_failed': 'Falsches Passwort',
    'authentication.kinds.locked_out': 'Neue Geräte gesperrt',
    'authentication.kinds.signed_out': 'Abgemeldet',
    'authentication.kinds.sessions_ended': 'Sitzungen beendet',
    'authentication.kinds.revoked': 'Konto gesperrt',
    'authentication.kinds.breach_check_failed': 'Passwort nicht gegen Datenlecks geprüft',
    'authentication.kinds.known_password': 'Anmeldung mit bekanntem Passwort',
    'authentication.kinds.sign_in_refused': 'Anmeldung abgelehnt',
    'authentication.kinds.device_forgotten': 'Gerät gilt als neu',
    'authentication.kinds.password_reset': 'Passwort zurückgesetzt',
    'authentication.kinds.password_changed': 'Passwort geändert',
    'authentication.kinds.registered': 'Konto angelegt',
    'authentication.kinds.two_factor_enabled': 'Zwei-Faktor-Anmeldung an',
    'authentication.kinds.two_factor_disabled': 'Zwei-Faktor-Anmeldung aus',
    'authentication.kinds.two_factor_reset': 'Zwei-Faktor-Anmeldung zurückgesetzt',
    'authentication.kinds.recovery_codes_regenerated': 'Neue Ersatzcodes',
    'authentication.kinds.recovery_code_used': 'Ersatzcode benutzt',
    'authentication.kinds.second_factor_failed': 'Falscher Code',
    'authentication.kinds.second_factor_spent': 'Zweiter Faktor verbraucht',
    'authentication.kinds.remembered': 'Angemeldet geblieben',
    'authentication.kinds.remember_cookie_stolen': 'Gestohlenes Browser-Cookie beendet',
    'authentication.kinds.devices_ended': 'Browser abgemeldet',
    'authentication.kinds.setting_loosened': 'Anmelde-Einstellung geöffnet',
    'authentication.kinds.first_password_link_sent': 'Link zum ersten Passwort verschickt',
    'authentication.kinds.first_password_link_made': 'Link zum ersten Passwort auf der Konsole erstellt',
    'authentication.kinds.address_changed': 'Adresse geändert',
    'authentication.kinds.address_confirmed': 'Neue Adresse per Link bestätigt',
    'authentication.kinds.magic_link_sent': 'Link zum Anmelden verschickt',
    'authentication.kinds.magic_link_used': 'Mit einem Link aus der Mail angemeldet',
    'authentication.kinds.magic_code_used': 'Mit dem Code aus der Mail angemeldet',
    'authentication.kinds.magic_code_failed': 'Falscher Code aus der Mail',
    'authentication.kinds.magic_codes_stopped': 'Codes aus der Mail nach 100 falschen gesperrt',
    'authentication.settings.title': 'Anmeldung',
    'authentication.settings.description': 'Wie man sich bei dieser Installation anmeldet.',
    'authentication.settings.accounts': 'Konten',
    'authentication.settings.accounts_hint': 'Wer ein Konto anlegen darf und wie ein vergessenes Passwort zurückkommt.',
    'authentication.settings.mail_missing':
        'Noch geht keine Mail hinaus, deshalb sind Registrieren und Passwort-Zurücksetzen aus, egal was hier eingestellt ist. Sie gehen an, sobald Mail funktioniert.',
    'authentication.settings.registration': 'Jeder darf sich registrieren',
    'authentication.settings.email_verification': 'Neue Konten bestätigen ihre Adresse',
    'authentication.settings.password_reset': 'Ein vergessenes Passwort lässt sich per Mail zurücksetzen',
    'authentication.settings.two_factor': 'Zweiter Faktor',
    'authentication.settings.two_factor_hint':
        'Wer sich neben dem Passwort mit einem Code aus einer Authenticator-App anmeldet.',
    'authentication.settings.two_factor_hint_passkeys':
        'Wer sich neben dem Passwort mit einem Code aus einer Authenticator-App anmeldet. Wo Passkeys an sind, zählt auch ein Passkey als zweiter Faktor.',
    'authentication.settings.two_factor_off': 'Niemand kann ihn einrichten; eingerichtete gelten weiter',
    'authentication.settings.two_factor_optional': 'Jeder darf ihn einrichten',
    'authentication.settings.two_factor_required': 'Jeder muss ihn einrichten',
    'authentication.settings.managers': 'Wer Konten verwaltet, braucht ihn',
    'authentication.settings.notices': 'Hinweise',
    'authentication.settings.notices_hint': 'Wovon Besitzer per Mail erfahren.',
    'authentication.settings.new_device_mail': 'Eine Anmeldung auf einem neuen Gerät',
    'authentication.settings.opens':
        'Eine Einstellung zu öffnen fragt nach deinem Passwort und steht danach in deinem Sicherheitsprotokoll: den zweiten Faktor nicht mehr von allen oder nicht mehr von Verwaltern zu verlangen oder ihn abzuschalten.',
    'authentication.settings.changed_meanwhile':
        'Jemand anderes hat diese Einstellung inzwischen geändert. Jetzt steht hier, was gilt.',
    'authentication.settings.save': 'Speichern',
    'authentication.login.passkey': 'Mit Passkey anmelden',
    'authentication.login.or': 'oder',
    'authentication.challenge.passkey': 'Passkey verwenden',
    'authentication.challenge.passkey_description':
        'Bestätige mit einem deiner Passkeys oder gib einen deiner Ersatzcodes ein.',
    'authentication.passkeys.title': 'Passkeys',
    'authentication.passkeys.description':
        'Statt mit einem Passwort meldest du dich mit Fingerabdruck, Gesicht oder Geräte-PIN an. Ein Passkey gilt nur für diese Seite, eine gefälschte bekommt nichts davon. Einen zu entfernen meldet dich in allen anderen Browsern ab.',
    'authentication.passkeys.none': 'Noch kein Passkey.',
    'authentication.passkeys.added': 'Hinzugefügt :when',
    'authentication.passkeys.used': 'Zuletzt verwendet :when',
    'authentication.passkeys.never_used': 'Noch nicht verwendet',
    'authentication.passkeys.synced': 'Synchronisiert',
    'authentication.passkeys.name': 'Name',
    'authentication.passkeys.name_hint': 'Damit du ihn später wiedererkennst, etwa „iPhone“ oder „Arbeitslaptop“.',
    'authentication.passkeys.add': 'Passkey hinzufügen',
    'authentication.passkeys.rename': 'Umbenennen',
    'authentication.passkeys.save': 'Speichern',
    'authentication.passkeys.cancel': 'Abbrechen',
    'authentication.passkeys.remove': 'Entfernen',
    'authentication.passkeys.full':
        'Dieses Konto hat 20 Passkeys, mehr gehen nicht. Entferne einen, um einen neuen hinzuzufügen.',
    'authentication.passkeys.off': 'Passkeys hinzuzufügen ist abgeschaltet. Deine vorhandenen gelten weiter.',
    'authentication.passkeys.unsupported': 'Dieser Browser kann keine Passkeys anlegen.',
    'authentication.passkeys.last_one':
        'Dieses Konto muss sich mit einem zweiten Faktor anmelden, deshalb bleibt sein letzter Passkey.',
    'authentication.passkeys.canceled':
        'Kein Passkey verwendet: abgebrochen, abgelaufen oder keiner für diese Seite auf dem Gerät.',
    'authentication.passkeys.failed': 'Der Passkey hat nicht funktioniert. Versuch es noch einmal.',
    'authentication.passkeys.codes_hint':
        'Ersatzcodes melden dich an, wenn kein Gerät mit deinen Passkeys zur Hand ist.',
    'authentication.passkeys.new_codes_hint':
        'Bewahre sie sicher auf: Jeder gilt einmal, und sie werden nur jetzt gezeigt.',
    'authentication.confirm.passkey': 'Mit Passkey bestätigen',
    'authentication.confirm.description_with_passkey':
        'Änderungen auf dieser Seite fragen zuerst nach einer Bestätigung: mit einem Passkey oder mit Passwort und Code. Sie gilt 15 Minuten.',
    'authentication.kinds.passkey_added': 'Passkey hinzugefügt',
    'authentication.kinds.passkey_renamed': 'Passkey umbenannt',
    'authentication.kinds.passkey_removed': 'Passkey entfernt',
    'authentication.kinds.passkey_clone_suspected': 'Passkey womöglich kopiert',
    'authentication.settings.passkeys': 'Passkeys',
    'authentication.settings.passkeys_hint':
        'Anmelden ohne Passwort, mit Fingerabdruck, Gesicht oder Geräte-PIN. Ein Passkey zählt als beide Faktoren.',
    'authentication.settings.passkeys_on': 'Jeder darf Passkeys hinzufügen und sich damit anmelden',
    'authentication.settings.passkeys_unavailable':
        'Passkeys brauchen APP_URL mit HTTPS und Domainnamen, oder localhost während der Entwicklung.',
    'authentication.settings.magic_link': 'Link per Mail',
    'authentication.settings.magic_link_hint':
        'Ein Link und ein Code per Mail, die das Passwort ersetzen. Sie beweisen das Postfach, keinen zweiten Faktor.',
    'authentication.settings.magic_link_off': 'Niemand meldet sich mit einem Link an',
    'authentication.settings.magic_link_with_second_factor':
        'Konten mit zweitem Faktor; der wird nach dem Link weiter abgefragt',
    'authentication.settings.magic_link_everyone':
        'Jedes Konto; ohne zweiten Faktor meldet dann das Postfach allein an',
    'authentication.settings.magic_link_minutes': 'Minuten, die ein Link gilt, 5 bis 15',
    'authentication.settings.magic_link_opens':
        'Links für jedes Konto und mehr als 10 Minuten fragen nach deinem Passwort und kommen in dein Sicherheitsprotokoll.',
    'authentication.settings.magic_link_mail_missing': 'Links gehen erst raus, wenn Mails funktionieren.',
    'authentication.login.provider': 'Weiter mit :provider',
    'authentication.register_social.title': 'Konto anlegen?',
    'authentication.register_social.description': 'Dein :provider-Konto ist hier noch mit keinem Konto verknüpft.',
    'authentication.register_social.email_hint':
        'Die Adresse, die :provider bestätigt hat. Dein Konto hier bekommt sie.',
    'authentication.register_social.submit': 'Konto anlegen',
    'authentication.register_social.code_hint':
        'An diese Adresse ging ein Code: Ob sie heute noch dir gehört, weiß :provider nicht. Er gilt 10 Minuten.',
    'authentication.register_social.code_again': 'Neuen Code schicken',
    'authentication.register_social.have_account':
        'Schon ein Konto hier? Melde dich an und verknüpfe :provider dann unter Sicherheit.',
    'authentication.register_social.login': 'Zurück zur Anmeldung',
    'authentication.confirm.description_provider':
        'Vor Änderungen auf dieser Seite meldest du dich noch einmal bei einem verknüpften Anbieter an. Das gilt 15 Minuten.',
    'authentication.confirm.description_provider_with_code':
        'Vor Änderungen auf dieser Seite meldest du dich noch einmal bei einem verknüpften Anbieter an und gibst dann einen Code aus deiner App ein. Das gilt 15 Minuten.',
    'authentication.confirm.description_provider_or_passkey':
        'Änderungen auf dieser Seite fragen zuerst nach einer Bestätigung: mit einem Passkey oder bei einem verknüpften Anbieter und mit Code. Sie gilt 15 Minuten.',
    'authentication.confirm.description_only_passkey':
        'Änderungen auf dieser Seite fragen zuerst nach einer Bestätigung mit einem Passkey. Sie gilt 15 Minuten.',
    'authentication.confirm.description_no_way':
        'Dieses Konto hat kein Passwort, und keiner seiner Anbieter meldet hier gerade an. Melde dich ab und wähle über „Passwort vergessen?“ ein Passwort, oder wende dich an die Verwaltung dieser Anwendung.',
    'authentication.confirm.description_code_left':
        'Dein Anbieter hat dich bestätigt. Gib jetzt einen Code aus deiner App oder einen Ersatzcode ein.',
    'authentication.confirm.provider': 'Mit :provider bestätigen',
    'authentication.confirm.confirmed_without_password':
        'Bestätigt. 15 Minuten lang fragen Änderungen nicht noch einmal nach.',
    'authentication.password.description_none':
        'Dieses Konto hat kein Passwort. Mit einem meldest du dich auch ohne Anbieter an. Es festzulegen meldet dich in allen anderen Browsern ab.',
    'authentication.identities.title': 'Verknüpfte Konten',
    'authentication.identities.description':
        'Konten anderswo, mit denen du dich hier anmeldest. Verknüpfen und Trennen kommen in dein Sicherheitsprotokoll, und du bekommst eine Mail. Trennen meldet dich in allen anderen Browsern ab.',
    'authentication.identities.none': 'Noch kein Konto verknüpft.',
    'authentication.identities.link': ':provider verknüpfen',
    'authentication.identities.unlink': 'Trennen',
    'authentication.identities.unlink_named': ':provider :account trennen',
    'authentication.identities.linked': 'Verknüpft :when',
    'authentication.identities.used': 'Zuletzt verwendet :when',
    'authentication.identities.never_used': 'Noch nicht verwendet',
    'authentication.identities.switched_off': 'Abgeschaltet',
    'authentication.identities.full':
        'Dieses Konto hat 10 verknüpfte Konten, mehr gehen nicht. Trenne eins, um ein neues zu verknüpfen.',
    'authentication.identities.off': 'Konten zu verknüpfen ist abgeschaltet.',
    'authentication.kinds.identity_linked': 'Konto bei einem Anbieter verknüpft',
    'authentication.kinds.identity_unlinked': 'Konto bei einem Anbieter getrennt',
    'authentication.kinds.identity_used': 'Mit einem verknüpften Konto angemeldet',
    'authentication.settings.social': 'Konten anderswo',
    'authentication.settings.social_hint':
        'Ob man sich mit einem Konto bei einem Anbieter anmeldet, sobald man es mit seinem hier verknüpft hat. Solange sich jeder registrieren darf, bekommt auch jemand Neues so ein Konto.',
    'authentication.settings.social_off': 'Niemand meldet sich damit an',
    'authentication.settings.social_with_second_factor':
        'Es ersetzt das Passwort; der zweite Faktor eines Kontos wird weiter abgefragt',
    'authentication.settings.social_trusted': 'Ihm wird vertraut: Der zweite Faktor eines Kontos wird nicht abgefragt',
    'authentication.settings.social_unavailable':
        'Hier geht es nicht: Client-ID oder Geheimnis fehlen, oder das Sitzungs-Cookie steht auf strict.',
    'authentication.settings.social_opens':
        'Einen Anbieter einzuschalten und ihm zu vertrauen fragt nach deinem Passwort und kommt in dein Sicherheitsprotokoll.',
    'authentication.settings.social_none':
        'Noch hat kein Anbieter Client-ID und Geheimnis. Sobald der Server sie hat, steht er hier.',
};

export const messages: Record<string, Record<MessageKey, string>> = { en, de };

function shared(translations: Translations | undefined, key: string): string | undefined {
    // laravel-rust-localization 0.9 shares every text by its whole key, earlier versions by groups.
    const whole = translations?.[key];
    if (typeof whole === 'string') {
        return whole;
    }
    let found: string | Translations | undefined = translations;

    for (const segment of key.split('.')) {
        found = typeof found === 'object' ? found[segment] : undefined;
    }

    return typeof found === 'string' ? found : undefined;
}

/** The page's language; the same functions from render to render, so an effect that uses them doesn't start over. */
export function useTranslation() {
    const { locale, translations } = usePage<{ locale?: string; translations?: Translations }>().props;
    // Laravel names locales with an underscore ("pt_BR"), BCP 47 with a hyphen ("pt-BR"): the language comes first in
    // both.
    const language = locale?.split(/[-_]/)[0] || 'en';

    return useMemo(
        () => ({
            locale: language,
            // `:count` and `:counter` are two placeholders, so each is replaced by its whole name.
            t: (key: MessageKey, replace: Record<string, string | number> = {}) =>
                (
                    shared(translations, key) ?? (Object.hasOwn(messages, language) ? messages[language] : en)[key]
                ).replace(/:(\w+)/g, (placeholder, name: string) =>
                    Object.hasOwn(replace, name) ? String(replace[name]) : placeholder,
                ),
            /** A moment as the reader's language writes it. */
            when: (moment: string) =>
                new Intl.DateTimeFormat(language, { dateStyle: 'medium', timeStyle: 'short' }).format(new Date(moment)),
        }),
        [language, translations],
    );
}
