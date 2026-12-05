import { type ReactNode } from 'react';

// One plain field in place of the slots: the tests type the code, as a person does.
export function InputOTP({
    id,
    value,
    onChange,
    maxLength,
    'aria-label': label,
    'aria-invalid': invalid,
    autoFocus,
}: {
    id?: string;
    value: string;
    onChange: (value: string) => void;
    maxLength: number;
    inputMode?: 'numeric';
    autoComplete?: string;
    autoFocus?: boolean;
    'aria-label'?: string;
    'aria-invalid'?: boolean;
    children: ReactNode;
}) {
    return (
        <input
            id={id}
            value={value}
            maxLength={maxLength}
            aria-label={label}
            aria-invalid={invalid}
            autoFocus={autoFocus}
            onChange={(event) => onChange(event.target.value)}
        />
    );
}

export function InputOTPGroup({ children }: { children: ReactNode }) {
    return <>{children}</>;
}

export function InputOTPSlot({ index }: { index: number }) {
    return <span hidden data-slot={index} />;
}

export function InputOTPSeparator() {
    return null;
}
