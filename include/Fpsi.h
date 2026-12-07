#pragma once

#include "FpsiConfig.h"

// uniqueCell
void fuzzyPsiUniqueCellL0(const FpsiConfig &config);
void fuzzyPsiUniqueCellLp(const FpsiConfig &config);
void fuzzyPsiUniqueCellPxL0(const FpsiConfig &config);
void fuzzyPsiUniqueCellPxLp(const FpsiConfig &config);
void fuzzyPsiUniqueCellSenderL0(const FpsiConfig &config);
void fuzzyPsiUniqueCellSenderLp(const FpsiConfig &config);
void fuzzyPsiUniqueCellSenderPxL0(const FpsiConfig &config);

// uniqueBlock
void fuzzyPsiUniqueBlockL0(const FpsiConfig &config);
void fuzzyPsiUniqueBlockLp(const FpsiConfig &config);
void fuzzyPsiUniqueBlockPxL0(const FpsiConfig &config);
void fuzzyPsiUniqueBlockPxLp(const FpsiConfig &config);
void fuzzyPsiUniqueBlockPxAugLp(const FpsiConfig &config);

// disJoint
void fuzzyPsiL0(const FpsiConfig &config);
void fuzzyPsiLp(const FpsiConfig &config);
void fuzzyPsiPrefixL0(const FpsiConfig &config);
void fuzzyPsiPrefixLp(const FpsiConfig &config);

// Cell-offset ssFMat followed by element transfer or cardinality.
void fuzzyPsiOffset(const FpsiConfig &config, bool senderSided = false);
void fuzzyPsiOffsetCardinality(const FpsiConfig &config, bool senderSided = false);

// Sender-private FPSI: reveal matching receiver indices.
void fuzzyPsiSp(const FpsiConfig &config, bool senderSided = false);
