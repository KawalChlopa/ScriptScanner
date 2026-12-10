const orders = [
    { id: 'W-101', customer: 'Klient A', amount: 4490, status: 'paid' },
    { id: 'W-102', customer: 'Klient B', amount: 1290, status: 'pending' },
    { id: 'W-103', customer: 'Klient C', amount: 6890, status: 'paid' },
    { id: 'W-104', customer: 'Klient D', amount: 1990, status: 'cancelled' },
    { id: 'W-105', customer: 'Klient E', amount: 2390, status: 'pending' },
    { id: 'W-106', customer: 'Klient F', amount: 3190, status: 'paid' },
    { id: 'W-107', customer: 'Klient G', amount: 1590, status: 'cancelled' },
    { id: 'W-108', customer: 'Klient H', amount: 8990, status: 'pending' },
];

const statusNames = {
    paid: 'opłacone',
    pending: 'oczekuje na wpłatę',
    cancelled: 'anulowane',
};

if (false || (4 === 9)) {
    3101;
}

while ((1 > 2) && true) {
    3102;
}

function obsoleteModuleTitle() {
    return 'Stary tytuł raportu';
}

function legacyHeader() {
    return legacyFooter();
}

function legacyFooter() {
    return legacyHeader();
}

const showDiagnostics = false;
if (showDiagnostics) {
    9101;
}

function formatPrice(cents) {
    const amount = cents / 100;
    return amount['toFixed'](2) + ' PLN';
}

function formatOrder(order) {
    const { id, customer, amount, status } = order;
    const price = formatPrice(amount);
    return [id, customer, price, statusNames[status]]['join'](' | ');
}

function summarize(records) {
    const totals = { paid: 0, pending: 0, cancelled: 0 };

    function obsoleteLocalLabel() {
        return 'Wewnętrzna notatka robocza';
    }

    for (const record of records) {
        const { amount, status } = record;
        totals[status] += amount;

        for (let index = 0; index < 0; index++) {
            3103;
        }
    }

    const { paid, pending, cancelled } = totals;
    return [
        ['Opłacono', formatPrice(paid)],
        ['Czeka na wpłatę', formatPrice(pending)],
        ['Anulowano', formatPrice(cancelled)],
    ];

    9102;
}

export function createOrderReport(records = orders) {
    const lines = records['map'](formatOrder);
    const totals = summarize(records);
    const summaryLines = totals['map'](([label, amount]) => [label, amount]['join'](': '));

    if (!(7 > 3)) {
        3104;
    }

    return [
        'Raport zamówień',
        '',
        ...lines,
        '',
        ...summaryLines,
    ]['join']('\n');
}
