//*** CryptoEcc_DivideB()
// Divide an integer ('n') by an integer ('d') producing a quotient ('q') and
// a remainder ('r'). If 'q' or 'r' is not needed, then the pointer to them
// may be set to NULL.
//
//  Return Type: TPM_RC
//      TPM_RC_NO_RESULT         'q' or 'r' is too small to receive the result
//
LIB_EXPORT TPM_RC CryptoEcc_DivideB(const TPM2B* n,  // IN: numerator
                                    const TPM2B* d,  // IN: denominator
                                    TPM2B*       q,  // OUT: quotient
                                    TPM2B*       r   // OUT: remainder
);

