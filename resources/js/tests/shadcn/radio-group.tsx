import { createContext, type ReactNode, useContext } from 'react';

const Group = createContext<{ value: string; onValueChange: (value: string) => void } | null>(null);

export function RadioGroup({
    value,
    onValueChange,
    children,
    ...props
}: {
    value: string;
    onValueChange: (value: string) => void;
    className?: string;
    'aria-label'?: string;
    children: ReactNode;
}) {
    return (
        <div role="radiogroup" aria-label={props['aria-label']}>
            <Group.Provider value={{ value, onValueChange }}>{children}</Group.Provider>
        </div>
    );
}

export function RadioGroupItem({ value, id, disabled }: { value: string; id?: string; disabled?: boolean }) {
    const group = useContext(Group);

    return (
        <input
            type="radio"
            id={id}
            value={value}
            checked={group?.value === value}
            disabled={disabled}
            onChange={() => group?.onValueChange(value)}
        />
    );
}
