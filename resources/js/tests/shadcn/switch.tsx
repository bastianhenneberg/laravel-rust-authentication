export function Switch({
    id,
    checked,
    onCheckedChange,
}: {
    id?: string;
    checked: boolean;
    onCheckedChange: (checked: boolean) => void;
}) {
    return (
        <input
            type="checkbox"
            role="switch"
            id={id}
            checked={checked}
            onChange={(event) => onCheckedChange(event.target.checked)}
        />
    );
}
