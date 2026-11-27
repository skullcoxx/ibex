// SPDX-License-Identifier: Apache-2.0
// Functional two-share Boolean masking unit (area-lean version).
// This is a functional prototype: the random input must be supplied by a
// suitable entropy/RBG subsystem before any security claim can be made.
//
// Operations (op_i):
//   mask, unmask, remask, xor, not, and, ior, sll, srl, ror, rbgsamp.
// AND/IOR follow Algorithms 7 and 8 of the masking-ISE paper (no fresh
// randomness; the inputs must be independent). Shifts fill the vacated bits
// with the same random bits in both shares (Algorithms 12/13); rotates act on
// each share separately (Algorithm 14). The shift/rotate amount arrives on
// scalar_i[4:0]. rbgsamp returns one random word in result0.
//
// Interface contract (provided by the ID-stage sequencer): op_i, scalar_i and
// the operand shares x0_i/x1_i/y0_i/y1_i are HELD STABLE from start_i until
// result_ready_i. The unit therefore keeps no copy of them; results are
// combinational functions of the held inputs and one registered random word.
// SLL, SRL and ROR share one 32-bit rotator per share:
//   rotate-left by n  ==  rotate-right by (-n), then replace wrapped bits.
module ibex_mask #(
  parameter int unsigned XLEN = 32
) (
  input  logic              clk_i,
  input  logic              rst_ni,

  input  logic              start_i,
  input  logic [3:0]        op_i,
  input  logic [XLEN-1:0]   scalar_i,
  input  logic [XLEN-1:0]   x0_i,
  input  logic [XLEN-1:0]   x1_i,
  input  logic [XLEN-1:0]   y0_i,
  input  logic [XLEN-1:0]   y1_i,

  output logic              rnd_req_o,
  input  logic              rnd_valid_i,
  input  logic [XLEN-1:0]   rnd_data_i,

  output logic              busy_o,
  output logic              result_valid_o,
  input  logic              result_ready_i,
  output logic [XLEN-1:0]   result0_o,
  output logic [XLEN-1:0]   result1_o,
  output logic              illegal_op_o
);

  localparam logic [3:0] OP_MASK   = 4'b0000;
  localparam logic [3:0] OP_UNMASK = 4'b0001;
  localparam logic [3:0] OP_REMASK = 4'b0010;
  localparam logic [3:0] OP_XOR    = 4'b0011;
  localparam logic [3:0] OP_AND    = 4'b0100;
  localparam logic [3:0] OP_NOT    = 4'b0101;
  localparam logic [3:0] OP_IOR    = 4'b0110;
  localparam logic [3:0] OP_SLL    = 4'b0111;
  localparam logic [3:0] OP_SRL    = 4'b1000;
  localparam logic [3:0] OP_ROR    = 4'b1001;
  localparam logic [3:0] OP_RBG    = 4'b1010;

  typedef enum logic [1:0] {
    IDLE,
    WAIT_RANDOM,
    DONE
  } state_e;

  state_e          state_q, state_d;
  logic [XLEN-1:0] rnd_q;          // the only operand-side state: one registered random word
  logic            op_needs_rnd;
  logic            op_defined;

  always_comb begin
    op_needs_rnd = 1'b0;
    op_defined   = 1'b1;
    case (op_i)
      OP_MASK, OP_REMASK, OP_XOR, OP_NOT, OP_SLL, OP_SRL, OP_RBG: op_needs_rnd = 1'b1;
      OP_UNMASK, OP_AND, OP_IOR, OP_ROR:                          op_needs_rnd = 1'b0;
      default:                                                     op_defined   = 1'b0;
    endcase
  end

  always_comb begin
    state_d   = state_q;
    rnd_req_o = 1'b0;
    case (state_q)
      IDLE:        if (start_i) state_d = op_needs_rnd ? WAIT_RANDOM : DONE;
      WAIT_RANDOM: begin
        rnd_req_o = 1'b1;
        if (rnd_valid_i) state_d = DONE;
      end
      DONE:        if (result_ready_i) state_d = IDLE;
      default:     state_d = IDLE;
    endcase
  end

  always_ff @(posedge clk_i or negedge rst_ni) begin
    if (!rst_ni) begin
      state_q <= IDLE;
      rnd_q   <= '0;
    end else begin
      state_q <= state_d;
      if (state_q == WAIT_RANDOM && rnd_valid_i) rnd_q <= rnd_data_i;
    end
  end

  assign busy_o         = (state_q != IDLE);
  assign result_valid_o = (state_q == DONE);
  assign illegal_op_o   = !op_defined;

  function automatic logic [XLEN-1:0] ror_word(input logic [XLEN-1:0] v,
                                                input logic [4:0]      sh);
    logic [4:0] inv_sh;
    begin
      inv_sh   = ~sh + 5'd1;                   // (32 - sh) mod 32; sh = 0 gives v | v = v
      ror_word = (v >> sh) | (v << inv_sh);
    end
  endfunction

  // One rotator per share, shared by SLL / SRL / ROR.
  logic [4:0]      sh, rot_amt;
  logic [XLEN-1:0] rot0, rot1;
  logic [XLEN-1:0] sll_fill_mask, srl_fill_mask;

  assign sh      = scalar_i[4:0];
  assign rot_amt = (op_i == OP_SLL) ? (5'd0 - sh) : sh;
  assign rot0    = ror_word(x0_i, rot_amt);
  assign rot1    = ror_word(x1_i, rot_amt);

  // Bits that take random fill after a shift by sh.
  assign sll_fill_mask = (XLEN'(1) << sh) - XLEN'(1);
  assign srl_fill_mask = ~({XLEN{1'b1}} >> sh);

  always_comb begin
    result0_o = '0;
    result1_o = '0;
    case (op_i)
      OP_MASK: begin
        result0_o = scalar_i ^ rnd_q;
        result1_o = rnd_q;
      end
      OP_UNMASK: begin
        result0_o = x0_i ^ x1_i;
      end
      OP_REMASK: begin
        result0_o = x0_i ^ rnd_q;
        result1_o = x1_i ^ rnd_q;
      end
      OP_XOR: begin
        result0_o = x0_i ^ y0_i ^ rnd_q;
        result1_o = x1_i ^ y1_i ^ rnd_q;
      end
      OP_AND: begin // Algorithm 7
        result1_o = (x1_i & y1_i) ^ (x1_i | ~y0_i);
        result0_o = (x0_i & y1_i) ^ (x0_i | ~y0_i);
      end
      OP_IOR: begin // Algorithm 8
        result1_o = (x1_i & y1_i) ^ (x1_i | y0_i);
        result0_o = (x0_i | y1_i) ^ (x0_i & y0_i);
      end
      OP_NOT: begin
        // Refresh both shares with the same random word. Their XOR is
        // ~(x0 ^ x1), implementing Boolean NOT.
        result0_o = x0_i ^ rnd_q;
        result1_o = ~x1_i ^ rnd_q;
      end
      OP_SLL: begin // Algorithm 12: vacated low bits take the same random bits
        result0_o = (rot0 & ~sll_fill_mask) | (rnd_q & sll_fill_mask);
        result1_o = (rot1 & ~sll_fill_mask) | (rnd_q & sll_fill_mask);
      end
      OP_SRL: begin // Algorithm 13: vacated high bits take the same random bits
        result0_o = (rot0 & ~srl_fill_mask) | (rnd_q & srl_fill_mask);
        result1_o = (rot1 & ~srl_fill_mask) | (rnd_q & srl_fill_mask);
      end
      OP_ROR: begin // Algorithm 14
        result0_o = rot0;
        result1_o = rot1;
      end
      OP_RBG: begin
        result0_o = rnd_q;
      end
      default: begin
        result0_o = '0;
        result1_o = '0;
      end
    endcase
  end

endmodule
