// SPDX-License-Identifier: Apache-2.0
// Functional two-share Boolean masking unit.
// This is a functional prototype: the random input must be supplied by a
// suitable entropy/RBG subsystem before any security claim can be made.
module ibex_mask #(
  parameter int unsigned XLEN = 32
) (
  input  logic              clk_i,
  input  logic              rst_ni,

  input  logic              start_i,
  input  logic [2:0]        op_i,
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

  localparam logic [2:0] OP_MASK   = 3'b000;
  localparam logic [2:0] OP_UNMASK = 3'b001;
  localparam logic [2:0] OP_REMASK = 3'b010;
  localparam logic [2:0] OP_XOR    = 3'b011;
  localparam logic [2:0] OP_NOT    = 3'b101;
  // OP_AND is intentionally unsupported until the paper's DOM/randomness
  // schedule is implemented and verified.

  typedef enum logic [1:0] {
    IDLE,
    WAIT_RANDOM,
    DONE
  } state_e;

  state_e state_q, state_d;
  logic [XLEN-1:0] result0_q, result1_q;
  logic            illegal_q;
  logic [2:0]      op_q;
  logic [XLEN-1:0] scalar_q, x0_q, x1_q, y0_q, y1_q;


  always_comb begin
    state_d = state_q;
    rnd_req_o = 1'b0;
    busy_o = (state_q != IDLE);
    result_valid_o = (state_q == DONE);
    result0_o = result0_q;
    result1_o = result1_q;
    illegal_op_o = illegal_q;

    case (state_q)
      IDLE: begin
        if (start_i) begin
          case (op_i)
            OP_UNMASK: state_d = DONE;
            OP_MASK, OP_REMASK, OP_XOR, OP_NOT: state_d = WAIT_RANDOM;
            default: state_d = DONE;
          endcase
        end
      end

      WAIT_RANDOM: begin
        rnd_req_o = 1'b1;
        if (rnd_valid_i) state_d = DONE;
      end

      DONE: begin
        if (result_ready_i) state_d = IDLE;
      end

      default: state_d = IDLE;
    endcase
  end

  always_ff @(posedge clk_i or negedge rst_ni) begin
    if (!rst_ni) begin
      state_q   <= IDLE;
      result0_q <= '0;
      result1_q <= '0;
      illegal_q <= 1'b0;
      op_q      <= '0;
      scalar_q  <= '0;
      x0_q      <= '0;
      x1_q      <= '0;
      y0_q      <= '0;
      y1_q      <= '0;
    end else begin
      state_q <= state_d;

      if (state_q == IDLE && start_i) begin
        illegal_q <= 1'b0;
        op_q      <= op_i;
        scalar_q  <= scalar_i;
        x0_q      <= x0_i;
        x1_q      <= x1_i;
        y0_q      <= y0_i;
        y1_q      <= y1_i;
        case (op_i)
          OP_UNMASK: begin
            result0_q <= x0_i ^ x1_i;
            result1_q <= '0;
          end
          OP_MASK, OP_REMASK, OP_XOR, OP_NOT: begin
            // Operands and operation are captured above on start_i.
            result0_q <= '0;
            result1_q <= '0;
          end
          default: begin
            result0_q <= '0;
            result1_q <= '0;
            illegal_q <= 1'b1;
          end
        endcase
      end

      if (state_q == WAIT_RANDOM && rnd_valid_i) begin
        case (op_q)
          OP_MASK: begin
            result0_q <= scalar_q ^ rnd_data_i;
            result1_q <= rnd_data_i;
          end
          OP_REMASK: begin
            result0_q <= x0_q ^ rnd_data_i;
            result1_q <= x1_q ^ rnd_data_i;
          end
          OP_XOR: begin
            result0_q <= x0_q ^ y0_q ^ rnd_data_i;
            result1_q <= x1_q ^ y1_q ^ rnd_data_i;
          end
          OP_NOT: begin
            // Refresh both shares with the same random word. Their XOR is
            // ~(x0 ^ x1), implementing Boolean NOT.
            result0_q <= x0_q ^ rnd_data_i;
            result1_q <= ~x1_q ^ rnd_data_i;
          end
          default: begin
            result0_q <= '0;
            result1_q <= '0;
            illegal_q <= 1'b1;
          end
        endcase
      end
    end
  end

endmodule
