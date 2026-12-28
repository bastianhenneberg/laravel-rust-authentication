import { Link, router, useForm, usePage } from '@inertiajs/react';
import { type FormEvent, useEffect, useRef, useState } from 'react';

import { Alert, AlertDescription } from '@/components/ui/alert';
import { Button } from '@/components/ui/button';
import { Checkbox } from '@/components/ui/checkbox';
import { Field, FieldError, FieldLabel } from '@/components/ui/field';
import { Input } from '@/components/ui/input';
import { type PageProps } from '@/wayfinder/pages';

import { ProviderButtons } from '../../../vendor/authentication/components/ProviderButtons';
import { GuestFrame } from '../../../vendor/authentication/frame';
import { useTranslation } from '../../../vendor/authentication/i18n';
import { autofillWorks, PasskeyError, passkeysWork, whyNot, withPasskey } from '../../../vendor/authentication/passkey';

export default function Login({
    deactivated,
    known_password,
    action,
    forgot_password,
    register,
    magic_link,
    passkey,
    providers,
}: PageProps<'vendor/authentication/Login'>) {
    const { t } = useTranslation();
    // A provider sends the browser back to this page as a new one, with what went wrong in the page's errors.
    const { errors } = usePage<{ errors: Record<string, string | undefined> }>().props;
    const byPasskey = passkey && passkeysWork();
    const form = useForm({ email: '', password: '', remember: false });
    const remember = useRef(form.data.remember);
    remember.current = form.data.remember;
    const [passkeyError, setPasskeyError] = useState<string | null>(null);
    const [asking, setAsking] = useState(false);
    const [round, setRound] = useState(0);
    const autofill = useRef<AbortController | null>(null);

    // The address field offers the passkeys of this site among its suggestions, until the button asks for one itself; a
    // passkey the server refused makes room for the next pick.
    useEffect(() => {
        if (!passkey) {
            return;
        }
        const controller = new AbortController();
        autofill.current = controller;
        void autofillWorks().then((works) => {
            if (works && !controller.signal.aborted) {
                withPasskey<{ redirect: string }>(
                    passkey.options,
                    passkey.verify,
                    () => ({ remember: remember.current }),
                    {
                        conditional: true,
                        signal: controller.signal,
                    },
                )
                    .then((answer) => answer && router.visit(answer.redirect))
                    .catch((error: unknown) => {
                        if (!controller.signal.aborted && error instanceof PasskeyError && error.answered) {
                            setPasskeyError(whyNot(error, t));
                            setRound((round) => round + 1);
                        }
                    });
            }
        });

        return () => controller.abort();
    }, [passkey, round, t]);

    async function signInWithPasskey() {
        if (!passkey) {
            return;
        }
        autofill.current?.abort();
        setAsking(true);
        setPasskeyError(null);
        try {
            const answer = await withPasskey<{ redirect: string }>(passkey.options, passkey.verify, () => ({
                remember: remember.current,
            }));
            if (answer) {
                router.visit(answer.redirect);
                return;
            }
        } catch (error) {
            setPasskeyError(whyNot(error, t));
        }
        setAsking(false);
        setRound((round) => round + 1);
    }

    function submit(event: FormEvent) {
        event.preventDefault();
        form.post(action, { onFinish: () => form.reset('password') });
    }

    return (
        <GuestFrame title={t('authentication.login.title')} description={t('authentication.login.description')}>
            {deactivated && (
                <Alert variant="destructive">
                    <AlertDescription>{t('authentication.login.deactivated')}</AlertDescription>
                </Alert>
            )}
            {known_password && (
                <Alert variant="destructive">
                    <AlertDescription>{t('authentication.login.known_password')}</AlertDescription>
                </Alert>
            )}
            {errors.social && (
                <Alert variant="destructive">
                    <AlertDescription>{errors.social}</AlertDescription>
                </Alert>
            )}
            <form onSubmit={submit} className="grid gap-6">
                <Field data-invalid={form.errors.email ? true : undefined}>
                    <FieldLabel htmlFor="email">{t('authentication.login.email')}</FieldLabel>
                    <Input
                        id="email"
                        type="email"
                        required
                        autoFocus
                        autoComplete={passkey ? 'username webauthn' : 'username'}
                        value={form.data.email}
                        onChange={(event) => form.setData('email', event.target.value)}
                        aria-invalid={form.errors.email ? true : undefined}
                    />
                    <FieldError>{form.errors.email}</FieldError>
                </Field>

                <Field data-invalid={form.errors.password ? true : undefined}>
                    <div className="flex items-center">
                        <FieldLabel htmlFor="password">{t('authentication.login.password')}</FieldLabel>
                        {forgot_password && (
                            <Link href={forgot_password} className="ml-auto text-sm underline underline-offset-4">
                                {t('authentication.login.forgot')}
                            </Link>
                        )}
                    </div>
                    <Input
                        id="password"
                        type="password"
                        required
                        autoComplete="current-password"
                        value={form.data.password}
                        onChange={(event) => form.setData('password', event.target.value)}
                        aria-invalid={form.errors.password ? true : undefined}
                    />
                    <FieldError>{form.errors.password}</FieldError>
                </Field>

                <Field orientation="horizontal">
                    <Checkbox
                        id="remember"
                        checked={form.data.remember}
                        onCheckedChange={(checked) => form.setData('remember', checked === true)}
                    />
                    <FieldLabel htmlFor="remember" className="font-normal">
                        {t('authentication.login.remember')}
                    </FieldLabel>
                </Field>

                <Button type="submit" className="w-full" disabled={form.processing}>
                    {t('authentication.login.submit')}
                </Button>
            </form>

            {(byPasskey || providers.length > 0) && (
                <div className="grid gap-3">
                    <p className="text-center text-sm text-muted-foreground">{t('authentication.login.or')}</p>
                    {byPasskey && (
                        <Button
                            type="button"
                            variant="outline"
                            className="w-full"
                            disabled={asking}
                            onClick={() => void signInWithPasskey()}
                        >
                            {t('authentication.login.passkey')}
                        </Button>
                    )}
                    {passkeyError && (
                        <p role="alert" className="text-center text-sm text-destructive">
                            {passkeyError}
                        </p>
                    )}
                    <ProviderButtons
                        providers={providers}
                        label="authentication.login.provider"
                        data={{ remember: form.data.remember }}
                        className="w-full"
                    />
                </div>
            )}

            {magic_link && (
                <p className="text-center text-sm">
                    <Link href={magic_link} className="underline underline-offset-4">
                        {t('authentication.login.magic_link')}
                    </Link>
                </p>
            )}

            {register && (
                <p className="text-center text-sm text-muted-foreground">
                    {t('authentication.login.no_account')}{' '}
                    <Link href={register} className="underline underline-offset-4">
                        {t('authentication.login.register')}
                    </Link>
                </p>
            )}
        </GuestFrame>
    );
}
