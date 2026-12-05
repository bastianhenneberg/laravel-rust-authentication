import { InputOTP, InputOTPGroup, InputOTPSeparator, InputOTPSlot } from '@/components/ui/input-otp';

// The code an authenticator app shows, in two groups of three like the app.
export function SixDigitCode({
    id,
    value,
    onChange,
    invalid,
    autoFocus,
    label,
}: {
    id: string;
    value: string;
    onChange: (code: string) => void;
    invalid: boolean;
    autoFocus?: boolean;
    label?: string;
}) {
    return (
        <InputOTP
            id={id}
            autoFocus={autoFocus}
            maxLength={6}
            inputMode="numeric"
            autoComplete="one-time-code"
            value={value}
            onChange={onChange}
            aria-invalid={invalid || undefined}
            aria-label={label}
        >
            <InputOTPGroup>
                {[0, 1, 2].map((index) => (
                    <InputOTPSlot key={index} index={index} />
                ))}
            </InputOTPGroup>
            <InputOTPSeparator />
            <InputOTPGroup>
                {[3, 4, 5].map((index) => (
                    <InputOTPSlot key={index} index={index} />
                ))}
            </InputOTPGroup>
        </InputOTP>
    );
}
