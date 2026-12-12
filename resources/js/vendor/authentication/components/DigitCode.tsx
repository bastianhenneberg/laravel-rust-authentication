import { InputOTP, InputOTPGroup, InputOTPSeparator, InputOTPSlot } from '@/components/ui/input-otp';

// A code of six digits from an authenticator app or eight from a mail, in two halves that are easier to compare.
export function DigitCode({
    id,
    digits,
    value,
    onChange,
    invalid,
    autoFocus,
    label,
}: {
    id: string;
    digits: 6 | 8;
    value: string;
    onChange: (code: string) => void;
    invalid: boolean;
    autoFocus?: boolean;
    label?: string;
}) {
    const half = digits / 2;

    return (
        <InputOTP
            id={id}
            autoFocus={autoFocus}
            maxLength={digits}
            inputMode="numeric"
            autoComplete="one-time-code"
            value={value}
            onChange={onChange}
            aria-invalid={invalid || undefined}
            aria-label={label}
        >
            <InputOTPGroup>
                {Array.from({ length: half }, (_, index) => (
                    <InputOTPSlot key={index} index={index} />
                ))}
            </InputOTPGroup>
            <InputOTPSeparator />
            <InputOTPGroup>
                {Array.from({ length: half }, (_, index) => (
                    <InputOTPSlot key={index} index={half + index} />
                ))}
            </InputOTPGroup>
        </InputOTP>
    );
}
