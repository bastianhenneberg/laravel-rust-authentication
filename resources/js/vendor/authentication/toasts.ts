// The wording of the toasts the package flashes after a change. A toast shows on whichever page the change leads to,
// so an application loads these few texts with every page; the rest of the wording comes with the package's pages.
const en = {
    'authentication.toasts.access_confirmed': 'Confirmed for 15 minutes.',
    'authentication.toasts.device_ended': 'That browser is signed out.',
    'authentication.toasts.device_forgotten': 'That browser no longer stays signed in.',
    'authentication.toasts.identity_linked': 'Account linked. You can sign in with it now.',
    'authentication.toasts.identity_unlinked': 'Account unlinked. Every other browser is signed out.',
    'authentication.toasts.identity_unlinked_and_agents_ended':
        'Account unlinked. Every other browser is signed out, and the access of your agents ended.',
    'authentication.toasts.other_devices_ended': 'Every other browser is signed out.',
    'authentication.toasts.other_devices_and_agents_ended':
        'Every other browser is signed out, and the access of your agents ended.',
    'authentication.toasts.passkey_added': 'Passkey added.',
    'authentication.toasts.passkey_removed': 'Passkey removed. Every other browser is signed out.',
    'authentication.toasts.passkey_renamed': 'Passkey renamed.',
    'authentication.toasts.password_changed': 'Password changed. Every other browser is signed out.',
    'authentication.toasts.password_changed_and_agents_ended':
        'Password changed. Every other browser is signed out, and the access of your agents ended.',
    'authentication.toasts.password_reset': 'Password saved. Sign in with it now.',
    'authentication.toasts.recovery_codes_new': 'New recovery codes. The old ones no longer work.',
    'authentication.toasts.registered': 'Your account is ready. Sign in now.',
    'authentication.toasts.reset_link_sent': 'If an account has this address, a link is on its way.',
    'authentication.toasts.magic_link_sent':
        'If an account may sign in this way, a link is on its way. It works only in this browser.',
    'authentication.toasts.set_up_first': 'Set up two-factor sign-in first.',
    'authentication.toasts.settings_saved': 'Sign-in settings saved.',
    'authentication.toasts.sign_up_code_mailed': 'Check your mail: a code is on its way.',
    'authentication.toasts.sign_up_mailed': 'Check your mail: a link confirms the sign-up.',
    'authentication.toasts.two_factor_off': 'Two-factor sign-in is off.',
    'authentication.toasts.two_factor_on': 'Two-factor sign-in is on.',
    'authentication.toasts.two_factor_pending': 'Scan the code with your authenticator app.',
    'authentication.toasts.two_factor_reset': 'Two-factor sign-in of that account is off.',
};

export type ToastKey = keyof typeof en;

const de: Record<ToastKey, string> = {
    'authentication.toasts.access_confirmed': 'Für 15 Minuten bestätigt.',
    'authentication.toasts.device_ended': 'Dieser Browser ist abgemeldet.',
    'authentication.toasts.device_forgotten': 'Dieser Browser bleibt nicht mehr angemeldet.',
    'authentication.toasts.identity_linked': 'Konto verknüpft. Du kannst dich jetzt damit anmelden.',
    'authentication.toasts.identity_unlinked': 'Konto getrennt. Alle anderen Browser sind abgemeldet.',
    'authentication.toasts.identity_unlinked_and_agents_ended':
        'Konto getrennt. Alle anderen Browser sind abgemeldet, und die Zugänge deiner Agenten sind beendet.',
    'authentication.toasts.other_devices_ended': 'Alle anderen Browser sind abgemeldet.',
    'authentication.toasts.other_devices_and_agents_ended':
        'Alle anderen Browser sind abgemeldet, und die Zugänge deiner Agenten sind beendet.',
    'authentication.toasts.passkey_added': 'Passkey hinzugefügt.',
    'authentication.toasts.passkey_removed': 'Passkey entfernt. Alle anderen Browser sind abgemeldet.',
    'authentication.toasts.passkey_renamed': 'Passkey umbenannt.',
    'authentication.toasts.password_changed': 'Passwort geändert. Alle anderen Browser sind abgemeldet.',
    'authentication.toasts.password_changed_and_agents_ended':
        'Passwort geändert. Alle anderen Browser sind abgemeldet, und die Zugänge deiner Agenten sind beendet.',
    'authentication.toasts.password_reset': 'Passwort gespeichert. Melde dich jetzt damit an.',
    'authentication.toasts.recovery_codes_new': 'Neue Ersatzcodes. Die alten gelten nicht mehr.',
    'authentication.toasts.registered': 'Dein Konto ist bereit. Melde dich jetzt an.',
    'authentication.toasts.reset_link_sent': 'Wenn ein Konto diese Adresse hat, ist ein Link unterwegs.',
    'authentication.toasts.magic_link_sent':
        'Wenn sich ein Konto so anmelden darf, ist ein Link unterwegs. Er gilt nur in diesem Browser.',
    'authentication.toasts.set_up_first': 'Richte zuerst die Zwei-Faktor-Anmeldung ein.',
    'authentication.toasts.settings_saved': 'Anmelde-Einstellungen gespeichert.',
    'authentication.toasts.sign_up_code_mailed': 'Sieh in dein Postfach: Ein Code ist unterwegs.',
    'authentication.toasts.sign_up_mailed': 'Sieh in dein Postfach: Ein Link bestätigt die Registrierung.',
    'authentication.toasts.two_factor_off': 'Die Zwei-Faktor-Anmeldung ist aus.',
    'authentication.toasts.two_factor_on': 'Die Zwei-Faktor-Anmeldung ist an.',
    'authentication.toasts.two_factor_pending': 'Scanne den Code mit deiner Authenticator-App.',
    'authentication.toasts.two_factor_reset': 'Die Zwei-Faktor-Anmeldung dieses Kontos ist aus.',
};

export const toasts: Record<string, Record<ToastKey, string>> = { en, de };
