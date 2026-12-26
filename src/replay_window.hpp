// Accepts every record counter of a session at most once.
#pragma once

#include <cstdint>

namespace nowseal {

class ReplayWindow {
public:
    // Check before opening a record. Call mark() only after its tag was verified.
    bool fresh(std::uint64_t counter) const {
        if (seen_ == 0 || counter > highest_) return true;
        const std::uint64_t age = highest_ - counter;
        return age < 64 && !(seen_ >> age & 1);
    }

    // The counter must be fresh.
    void mark(std::uint64_t counter) {
        if (seen_ == 0 || counter > highest_) {
            const std::uint64_t step = counter - highest_;
            seen_ = step < 64 ? seen_ << step | 1 : 1;
            highest_ = counter;
        } else {
            seen_ |= std::uint64_t{1} << (highest_ - counter);
        }
    }

private:
    std::uint64_t highest_ = 0;
    std::uint64_t seen_ = 0;  // bit i stands for highest_ - i, so 0 means that nothing has arrived yet
};

}  // namespace nowseal
