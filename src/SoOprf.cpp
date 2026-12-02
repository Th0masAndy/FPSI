#include "Prf.h"
#include "SoOprf.h"
#include <array>
#include <exception>
#include <coproto/Common/macoro.h>
#include <coproto/Socket/AsioSocket.h>
#include <macoro/start_on.h>
#include "secure-join/Defines.h"

namespace {

// Match the earlier full-send schedule: retain every OT batch, send every
// correction, and only then consume the corresponding replies in order.
macoro::task<> mod2FullSend(AltModWPrfReceiver &receiver,
    oc::MatrixView<const oc::block> u0, oc::MatrixView<const oc::block> u1,
    oc::MatrixView<oc::block> output, coproto::Socket &socket)
{
    std::exception_ptr error;
    try {
        std::vector<F4BitOtRecv> batches;
        batches.reserve(receiver.mMod2F4Req.batchCount());
        for (u64 offset = 0; offset < output.size();) {
            batches.emplace_back();
            auto &ots = batches.back();
            co_await receiver.mMod2F4Req.get(ots);
            const u64 count = std::min<u64>(ots.mOts.size(), output.size() - offset);
            if (count == 0) {
                throw std::logic_error("Empty OPRF correlation batch");
            }
            oc::AlignedUnVector<oc::block> correction(2 * count);
            for (u64 j = 0; j < count; ++j) {
                correction[2 * j] = u0.data()[offset + j] ^ ots.mChoiceLsb[j];
                correction[2 * j + 1] = u1.data()[offset + j] ^ ots.mChoiceMsb[j];
            }
            co_await socket.send(std::move(correction));
            offset += count;
        }
        u64 offset = 0;
        for (auto &ots : batches) {
            const u64 count = std::min<u64>(ots.mOts.size(), output.size() - offset);
            oc::AlignedUnVector<oc::block> correction(2 * count);
            co_await socket.recv(correction);
            for (u64 j = 0; j < count; ++j) {
                output.data()[offset + j] = ots.mOts[j]
                    ^ (u0.data()[offset + j] & correction[2 * j])
                    ^ (u1.data()[offset + j] & correction[2 * j + 1]);
            }
            offset += count;
        }
    } catch (...) {
        error = std::current_exception();
    }
    if (error) {
        if (!socket.closed()) {
            co_await socket.close();
        }
        std::rethrow_exception(error);
    }
}

// Adapt the receiver-only PRF through secureJoin's public stages. Its evaluate()
// calls a non-virtual conversion method, so scheduling is handled here in FPSI.
macoro::task<> evaluateOprf(AltModWPrfReceiver &receiver,
    oc::span<const oc::block> input, oc::span<oc::block> output,
    coproto::Socket &socket, PRNG &prng)
{
    if (!receiver.mUseMod2F4Ot || receiver.mDebug
        || receiver.mKeyMode != AltModPrfKeyMode::SenderOnly
        || receiver.mInputMode != AltModPrfInputMode::ReceiverOnly
        || receiver.mMod2F4Req.batchCount() <= 1) {
        co_await receiver.evaluate(input, output, socket, prng);
        co_return;
    }
    if (input.size() != receiver.mInputSize || output.size() != receiver.mInputSize) {
        throw std::invalid_argument("OPRF input/output length does not match");
    }
    if (receiver.mMod2F4Req.size() != oc::roundUpTo(output.size(), 128) * AltModPrf::MidSize) {
        throw std::logic_error("OPRF correlation count does not match");
    }

    receiver.preprocess();
    receiver.mKeyMultRecver.mDebug = false;
    receiver.mKeyMultSender.mDebug = false;
    const u64 columns = oc::divCeil(input.size(), 128);
    oc::Matrix<oc::block> expanded(AltModPrf::KeySize, columns, oc::AllocType::Uninitialized);
    AltModPrf::expandInput(input, expanded);
    oc::Matrix<oc::block> ek0, ek1;
    co_await receiver.mKeyMultSender.mult(expanded, {}, ek0, ek1, socket);

    oc::Matrix<oc::block> u0(AltModPrf::MidSize, columns, oc::AllocType::Uninitialized);
    oc::Matrix<oc::block> u1(AltModPrf::MidSize, columns, oc::AllocType::Uninitialized);
    AltModPrf::mACode.encode(ek1, ek0, u1, u0);
    ek0 = {};
    ek1 = {};

    oc::Matrix<oc::block> converted(AltModPrf::MidSize, columns);
    co_await mod2FullSend(receiver, u0, u1, converted, socket);
    AltModPrf::compressB(converted, output);
    receiver.mInputSize = 0;
}

} // namespace

SoOPRFSender::SoOPRFSender(uint64_t num_, uint64_t numThreads_, bool useOle_, coproto::Socket *socket_)
    : num(num_), numThreads(numThreads_), useOle(useOle_), socket(socket_)
{
    sender = new AltModWPrfSender();
    pool = new macoro::thread_pool();
    auto e = pool->make_work();
    pool->create_threads(numThreads);
    sender->mUseMod2F4Ot = !useOle;
    // socket[0]->setExecutor(*pool);
    // socket[1]->setExecutor(*pool);
    prng = new PRNG(oc::ZeroBlock);

    AltModPrf::KeyType senderKey = fpsi::fixedPrfKey();

    ole = new CorGenerator();
    ole->init(socket->fork(), *prng, 0, 1, std::max(u64(1024), u64(1 << 18)), 0);

    // std::vector<oc::block> rk(AltModPrf::KeySize);

    // for (u64 i = 0; i < AltModPrf::KeySize; ++i) {
    //     rk[i] = oc::block(i, *oc::BitIterator((u8 *)&sender->mKeyMultRecver.mKey, i));
    // }

    // sender->setKeyOts(kk, rk);

    std::vector<oc::block> rk(AltModPrf::KeySize);
    for (u64 i = 0; i < AltModPrf::KeySize; ++i) {
        rk[i] = oc::block(i, *oc::BitIterator((u8 *)&senderKey.binary, i));
    }
    // should be generated by OT (minor communication), here we simply use a fixed key for testing

    sender->init(num, *ole, AltModPrfKeyMode::SenderOnly, AltModPrfInputMode::ReceiverOnly, senderKey, rk);
}

void SoOPRFSender::setup()
{
    // Setup implementation (if needed)
}

void SoOPRFSender::OPRF(std::vector<oc::block> &y0)
{
    // coproto::sync_wait(socket[0]->send(std::string("hello from sender\n")) | macoro::start_on(*pool));
    auto r = coproto::sync_wait(coproto::when_all_ready(ole->start(), sender->evaluate({}, y0, *socket, *prng)));

    std::get<0>(r).result();
    std::get<1>(r).result();
}

SoOPRFSender::~SoOPRFSender()
{
    delete sender;
    delete prng;
    delete ole;
}

SoOPRFRecver::SoOPRFRecver(uint64_t num_, uint64_t numThreads_, bool useOle_, coproto::Socket *socket_)
    : num(num_), numThreads(numThreads_), useOle(useOle_), socket(socket_)
{
    recver = new AltModWPrfReceiver();
    pool = new macoro::thread_pool();
    auto e = pool->make_work();
    pool->create_threads(numThreads);
    recver->mUseMod2F4Ot = !useOle;
    // socket[0]->setExecutor(*pool);
    // socket[1]->setExecutor(*pool);
    prng = new PRNG(oc::OneBlock);

    // AltModPrf::KeyType kk;

    ole = new CorGenerator();
    ole->init(socket->fork(), *prng, 1, 1, std::max(u64(1024), u64(1 << 18)), 0);

    // std::vector<std::array<oc::block, 2>> sk(AltModPrf::KeySize);

    // for (u64 i = 0; i < AltModPrf::KeySize; ++i) {
    //     sk[i][0] = oc::block(i, 0);
    //     sk[i][1] = oc::block(i, 1);
    // }

    // recver->setKeyOts(sk);
    std::vector<std::array<oc::block, 2>> sk(AltModPrf::KeySize);
    for (u64 i = 0; i < AltModPrf::KeySize; ++i) {
        sk[i][0] = oc::block(i, 0);
        sk[i][1] = oc::block(i, 1);
    }

    recver->init(num, *ole, AltModPrfKeyMode::SenderOnly, AltModPrfInputMode::ReceiverOnly, {}, sk);
};

void SoOPRFRecver::setup()
{
    // Setup implementation (if needed)
}

void SoOPRFRecver::OPRF(std::vector<oc::block> &x, std::vector<oc::block> &y1)
{
    auto r = coproto::sync_wait(coproto::when_all_ready(ole->start(), evaluateOprf(*recver, x, y1, *socket, *prng)));

    std::get<0>(r).result();
    std::get<1>(r).result();
}

SoOPRFRecver::~SoOPRFRecver()
{
    delete recver;
    delete prng;
    delete ole;
}