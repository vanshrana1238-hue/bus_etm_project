## R1 Offline phone limits
An offline phone payment is rejected above Rs 50 per transaction or above Rs 200 per day.
## R2 Smart card limits
A smart card payment is rejected above Rs 200 per transaction or above Rs 500 per day. A card can hold at most Rs 500.
## R3 Sync
Offline digital payments stop if the ETM has not synced for 24 hours or its clock is unreliable. The ETM holds at most Rs 5,000 of unsynced offline sales.
## R4 Tickets
One ticket covers at most 20 passengers and at most Rs 2,000. A half ticket costs half of the full fare.
## R5 UPI
A UPI ticket is issued only after the payment webhook is verified. Payment received for a cancelled order is marked REFUND_NEEDED and must be refunded by the depot.
## R6 Refunds
Only depot or admin staff can record a refund. A refund adds a new record and never deletes the sale. Recording it does not send money back.
## R7 Blocked cards
A blocked card or phone must not be accepted. Ask for cash or UPI instead.